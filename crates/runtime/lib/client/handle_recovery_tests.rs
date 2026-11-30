use std::os::fd::{AsRawFd, FromRawFd};

use super::*;

fn pair() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        },
        0
    );
    let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    set_timeout(&pair.0).unwrap();
    set_timeout(&pair.1).unwrap();
    pair
}

fn fixture() -> (RecoveryIdentity, File, File) {
    let boot = rand::random();
    let (producer, reader) = log_spool::prepare_sealed(&boot).unwrap();
    let metadata = producer.metadata().unwrap();
    let identity = RecoveryIdentity {
        boot,
        key: rand::random(),
        device: metadata.dev(),
        inode: metadata.ino(),
        metrics: None,
        pressure: None,
    };
    (identity, producer, reader.try_clone_file().unwrap())
}

fn branch_fixture(
    identity: &RecoveryIdentity,
) -> (
    tempfile::TempDir,
    Arc<BranchGrantStore>,
    BranchGrantDescriptor,
) {
    let root = tempfile::tempdir().unwrap();
    let grant_id = "11".repeat(16);
    let output = root
        .path()
        .join(super::super::branch_grant::OUTPUT_ROOT)
        .join(&grant_id);
    std::fs::create_dir_all(&output).unwrap();
    let descriptor = BranchGrantDescriptor {
        request: microsandbox_protocol::control::BranchCaptureScoped {
            request_id: "request-1".into(),
            operation_id: "operation-1".into(),
            runtime_boot_id: format!("boot_{}", hex::encode(identity.boot)),
            expected_revision: 0,
            grant_id,
            branch_id: format!("branch_{}", "33".repeat(16)),
            guest_flush: None,
            record_integrity: false,
        },
        output: super::super::branch_grant::BranchGrantObject::from_file(
            &File::open(output).unwrap(),
        )
        .unwrap(),
        memory: None,
        reservation: None,
    };
    let store = Arc::new(BranchGrantStore::new(identity.boot, root.path().into()).unwrap());
    (root, store, descriptor)
}

#[test]
fn branch_grants_authenticate_complete_metadata_and_retry_without_reinstallation() {
    let (identity, _producer, reader) = fixture();
    let (_root, store, descriptor) = branch_fixture(&identity);
    for iteration in 0..3 {
        let (server, client) = pair();
        let server_identity = identity.clone();
        let server_reader = reader.try_clone().unwrap();
        let grants = Arc::clone(&store);
        let task = std::thread::spawn(move || {
            serve_peer_with_grants(
                &server_identity,
                &server_reader,
                None,
                None,
                Some(&grants),
                &server,
            )
        });
        grant_branch_peer(&identity, &client, &descriptor, None).unwrap();
        task.join().unwrap().unwrap();
        if iteration == 1 {
            store.consume(&descriptor.request).unwrap();
        }
    }
    assert!(store.consume(&descriptor.request).is_err());
}

#[test]
fn invalid_grant_authentication_and_unexpected_handles_do_not_consume_capacity() {
    let (identity, _producer, reader) = fixture();
    let (_root, store, descriptor) = branch_fixture(&identity);
    for malformed in [true, false] {
        let (server, client) = pair();
        let server_identity = identity.clone();
        let server_reader = reader.try_clone().unwrap();
        let grants = Arc::clone(&store);
        let task = std::thread::spawn(move || {
            serve_peer_with_grants(
                &server_identity,
                &server_reader,
                None,
                None,
                Some(&grants),
                &server,
            )
        });
        let challenge = receive(&client).unwrap();
        let nonce = [9; 32];
        let payload = microsandbox_protocol::wire::encode(&descriptor).unwrap();
        let mut packet = vec![3];
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&payload);
        let mut tag = grant_authenticator(
            &identity,
            b"grant",
            &challenge.bytes[..32],
            &nonce,
            &payload,
        )
        .unwrap()
        .finalize()
        .into_bytes();
        if malformed {
            tag[0] ^= 1;
        }
        packet.extend_from_slice(&tag);
        // Even an authenticated directory descriptor is invalid: no host mount authority crosses.
        send(
            &client,
            &packet,
            Some(File::open(_root.path()).unwrap().as_raw_fd()),
        )
        .unwrap();
        assert!(task.join().unwrap().is_err());
        assert!(store.consume(&descriptor.request).is_err());
    }
    store.install(descriptor.clone(), None).unwrap();
    store.consume(&descriptor.request).unwrap();
}

#[test]
fn restarted_host_recovers_pending_grant_identity_without_replaying_its_effect() {
    let (identity, _producer, reader) = fixture();
    let (root, store, descriptor) = branch_fixture(&identity);
    persist_branch_grant(root.path(), &File::open(root.path()).unwrap(), &descriptor).unwrap();
    store.install(descriptor.clone(), None).unwrap();
    // Only durable host bytes remain after the preparing host disappears.
    let recovered = read_branch_grant(root.path()).unwrap().unwrap();
    assert_eq!(recovered, descriptor);
    let (server, client) = pair();
    let grants = Arc::clone(&store);
    let server_identity = identity.clone();
    let task = std::thread::spawn(move || {
        serve_peer_with_grants(
            &server_identity,
            &reader,
            None,
            None,
            Some(&grants),
            &server,
        )
    });
    exchange_branch_peer(&identity, &client, &recovered, None, true).unwrap();
    task.join().unwrap().unwrap();
    assert!(store.consume(&descriptor.request).is_err());
    // A delayed delivery from the original host is ACKed, but cannot reinstall the revoked FD.
    store.install(descriptor.clone(), None).unwrap();
    assert!(store.consume(&descriptor.request).is_err());
}

#[test]
fn revoking_a_consumed_grant_does_not_abort_or_close_a_running_captures_output() {
    let (identity, _producer, reader) = fixture();
    let (_root, store, descriptor) = branch_fixture(&identity);
    store.install(descriptor.clone(), None).unwrap();
    let running = store.consume(&descriptor.request).unwrap();
    let (server, client) = pair();
    let grants = Arc::clone(&store);
    let server_identity = identity.clone();
    let task = std::thread::spawn(move || {
        serve_peer_with_grants(
            &server_identity,
            &reader,
            None,
            None,
            Some(&grants),
            &server,
        )
    });
    exchange_branch_peer(&identity, &client, &descriptor, None, true).unwrap();
    task.join().unwrap().unwrap();
    std::fs::write(running.output_path().join("still-running"), b"owned").unwrap();
    assert_eq!(
        std::fs::read(running.output_path().join("still-running")).unwrap(),
        b"owned"
    );
}

#[test]
fn durable_grant_reader_rejects_symlinks_aliases_and_unbounded_records() {
    let (identity, _producer, _reader) = fixture();
    let (root, _store, descriptor) = branch_fixture(&identity);
    let record = root.path().join(BRANCH_GRANT_FILE);
    let outside = root.path().join("not-a-record");
    std::fs::write(&outside, b"unchanged").unwrap();
    std::os::unix::fs::symlink(&outside, &record).unwrap();
    assert!(read_branch_grant(root.path()).is_err());
    persist_branch_grant(root.path(), &File::open(root.path()).unwrap(), &descriptor).unwrap();
    assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");
    std::fs::hard_link(&record, root.path().join("alias")).unwrap();
    assert!(read_branch_grant(root.path()).is_err());
}

#[test]
fn authenticated_recovery_returns_the_exact_read_only_cloexec_ring() {
    let (identity, producer, reader) = fixture();
    let mut writer = log_spool::LogSpoolWriter::adopt_sealed(producer).unwrap();
    writer
        .write(log_spool::LogStream::Runtime, b"retained\n")
        .unwrap();
    let (server, client) = pair();
    let server_identity = identity.clone();
    let task = std::thread::spawn(move || serve_peer(&server_identity, &reader, &server));
    let recovered = recover_peer(&identity, &client).unwrap();
    task.join().unwrap().unwrap();
    let file = recovered.try_clone_file().unwrap();
    assert_ne!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    assert!(
        matches!(&recovered.read_after(0).unwrap()[0], log_spool::LogEntry::Data { bytes, .. } if bytes == b"retained\n")
    );
}

#[test]
fn auxiliary_recovery_returns_exact_metrics_and_read_only_pressure() {
    let (mut identity, _producer, reader) = fixture();
    let (_metrics, metrics) = microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
    let (_publisher, pressure) =
        super::super::writeback::channel::PressurePublisher::create(identity.boot, 4096).unwrap();
    identity.metrics = Some(object_identity(&metrics).unwrap());
    identity.pressure = Some(PressureIdentity {
        object: object_identity(&pressure).unwrap(),
        maximum: 4096,
    });
    for kind in [1, 2] {
        let (server, client) = pair();
        let server_identity = identity.clone();
        let server_reader = reader.try_clone().unwrap();
        let server_metrics = metrics.try_clone().unwrap();
        let server_pressure = pressure.try_clone().unwrap();
        let task = std::thread::spawn(move || {
            serve_peer_with_auxiliary(
                &server_identity,
                &server_reader,
                Some(&server_metrics),
                Some(&server_pressure),
                &server,
            )
        });
        let recovered = recover_auxiliary_peer(&identity, kind, &client).unwrap();
        task.join().unwrap().unwrap();
        let expected = if kind == 1 { &metrics } else { &pressure };
        assert_eq!(
            recovered.metadata().unwrap().ino(),
            expected.metadata().unwrap().ino()
        );
        assert!(recovered.set_len(0).is_err());
        let access = unsafe { libc::fcntl(recovered.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE;
        assert_eq!(
            access,
            if kind == 1 {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            }
        );
        if kind == 2 {
            assert!(unsafe { memmap2::MmapOptions::new().map_mut(&recovered) }.is_err());
        }
    }
}

#[test]
fn auxiliary_recovery_rejects_wrong_object_kind_key_and_unadmitted_backing() {
    for fault in ["wrong-object", "wrong-kind", "wrong-key", "missing"] {
        let (mut identity, _producer, reader) = fixture();
        let (_metrics, metrics) = microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
        let (_other_metrics, other_metrics) =
            microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
        identity.metrics = Some(object_identity(&metrics).unwrap());
        let mut client_identity = identity.clone();
        if fault == "wrong-key" {
            client_identity.key[0] ^= 1;
        }
        if fault == "wrong-kind" {
            client_identity.pressure = Some(PressureIdentity {
                object: object_identity(&metrics).unwrap(),
                maximum: 4096,
            });
        }
        let (server, client) = pair();
        let task = std::thread::spawn(move || {
            let selected = match fault {
                "wrong-object" => Some(&other_metrics),
                "missing" => None,
                _ => Some(&metrics),
            };
            serve_peer_with_auxiliary(&identity, &reader, selected, None, &server)
        });
        let kind = if fault == "wrong-kind" { 2 } else { 1 };
        assert!(
            recover_auxiliary_peer(&client_identity, kind, &client).is_err(),
            "{fault}"
        );
        assert!(task.join().unwrap().is_err(), "{fault}");
    }
}

#[test]
fn auxiliary_manifest_is_durable_and_bootstrap_requires_the_bound_handles() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("runtime");
    crate::checkpoint::layout::initialize_new(&runtime).unwrap();
    let boot = rand::random();
    let state =
        super::super::runtime_capability::runtime_state_directory(&runtime, &boot, true).unwrap();
    let mut prepared = prepare(&runtime, &boot).unwrap();
    let (_metrics, metrics) = microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
    let (_publisher, pressure) =
        super::super::writeback::channel::PressurePublisher::create(boot, 4096).unwrap();
    prepared
        .bind_auxiliary(&runtime, Some(&metrics), Some((&pressure, 4096)))
        .unwrap();
    let record = read_record(&state).unwrap();
    assert_eq!(
        record.identity.metrics.as_ref().unwrap().inode,
        metrics.metadata().unwrap().ino()
    );
    assert_eq!(record.identity.pressure.as_ref().unwrap().maximum, 4096);
    assert!(
        prepared
            .bind_auxiliary(&runtime, Some(&metrics), None)
            .is_err()
    );

    let adopt = || {
        RecoveryServer::adopt(
            prepared.identity.clone(),
            &boot,
            prepared.listener.try_clone().unwrap(),
            prepared.reader.try_clone().unwrap(),
        )
        .unwrap()
    };
    assert!(adopt().start().is_err());
    assert!(
        adopt()
            .with_auxiliary(Some(metrics.try_clone().unwrap()), None)
            .is_err()
    );
    assert!(
        adopt()
            .with_auxiliary(Some(metrics), Some(pressure))
            .is_ok()
    );
    // Adding auxiliary identities never changes the original log exchange's transcript.
    let (server, client) = pair();
    let identity = prepared.identity.clone();
    let reader = prepared.reader.try_clone().unwrap();
    let task = std::thread::spawn(move || serve_peer(&identity, &reader, &server));
    assert!(recover_peer(&prepared.identity, &client).is_ok());
    task.join().unwrap().unwrap();
}

#[test]
fn earlier_log_only_identity_decodes_without_auxiliary_authority() {
    let (identity, _, _) = fixture();
    let bytes = serde_json::to_vec(&identity).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("metrics"));
    assert!(!String::from_utf8_lossy(&bytes).contains("pressure"));
    let decoded: RecoveryIdentity = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.metrics.is_none());
    assert!(decoded.pressure.is_none());
}

#[test]
fn authenticated_auxiliary_response_cannot_substitute_backing_or_leak_descriptors() {
    const CHILD: &str = "MSB_TEST_AUXILIARY_RECOVERY_FDS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Other parallel tests open descriptors, so count leaks only in a dedicated process.
        let name = format!(
            "{}::authenticated_auxiliary_response_cannot_substitute_backing_or_leak_descriptors",
            module_path!().split_once("::").unwrap().1
        );
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let (mut identity, _producer, _reader) = fixture();
    let (_metrics, metrics) = microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
    let (_other, other) = microsandbox_metrics::MetricsRegistry::create_isolated().unwrap();
    identity.metrics = Some(object_identity(&metrics).unwrap());
    let descriptors = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let baseline = descriptors();
    for _ in 0..64 {
        let (server, client) = pair();
        let server_identity = identity.clone();
        let wrong_file = other.try_clone().unwrap();
        let task = std::thread::spawn(move || {
            // Simulate a compromised runtime that knows this boot's key. A valid MAC is
            // not enough: the receiver must independently check the host's retained inode.
            let nonce = [37; 32];
            let mut challenge = Vec::from(nonce);
            challenge.extend_from_slice(&tag(&server_identity, b"server", &nonce, &[]));
            send(&server, &challenge, None).unwrap();
            let request = receive(&server).unwrap();
            let response = auxiliary_authenticator(
                &server_identity,
                1,
                b"handle",
                &nonce,
                &request.bytes[1..33],
            )
            .unwrap()
            .finalize()
            .into_bytes();
            send(&server, &response, Some(wrong_file.as_raw_fd())).unwrap();
        });
        assert!(recover_auxiliary_peer(&identity, 1, &client).is_err());
        task.join().unwrap();
        drop(client);
        assert_eq!(descriptors(), baseline);
    }
}

#[test]
fn wrong_keys_stale_challenges_and_extra_descriptors_never_return_handles() {
    for mode in [
        "wrong-key",
        "replayed",
        "extra-fd",
        "fragmented",
        "oversized",
    ] {
        let (identity, _producer, reader) = fixture();
        let (server, client) = pair();
        let server_identity = identity.clone();
        let task = std::thread::spawn(move || serve_peer(&server_identity, &reader, &server));
        let challenge = receive(&client).unwrap();
        let mut key = identity.clone();
        if mode == "wrong-key" {
            key.key[0] ^= 1;
        }
        let nonce = [9; 32];
        let server_nonce = if mode == "replayed" {
            &[0; 32][..]
        } else {
            &challenge.bytes[..32]
        };
        let mut request = Vec::from(nonce);
        request.extend_from_slice(&tag(&key, b"client", server_nonce, &nonce));
        if mode == "oversized" {
            request.resize(MAX_PACKET + 1, 0);
        }
        if mode == "fragmented" {
            request.truncate(32);
        }
        send(
            &client,
            &request,
            (mode == "extra-fd").then_some(client.as_raw_fd()),
        )
        .unwrap();
        assert!(receive(&client).is_err(), "{mode}");
        assert!(task.join().unwrap().is_err(), "{mode}");
    }
}

#[test]
fn valid_authentication_cannot_substitute_a_different_ring() {
    let (identity, _producer, _reader) = fixture();
    let (_, other_reader) = log_spool::prepare_sealed(&identity.boot).unwrap();
    let (server, client) = pair();
    let server_identity = identity.clone();
    let task = std::thread::spawn(move || {
        serve_peer(
            &server_identity,
            &other_reader.try_clone_file().unwrap(),
            &server,
        )
    });
    assert!(recover_peer(&identity, &client).is_err());
    task.join().unwrap().unwrap();
}

#[test]
fn host_manifest_pins_boot_and_process_identity_without_exposing_key_in_debug() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    crate::checkpoint::layout::initialize_new(&runtime).unwrap();
    let boot = rand::random();
    super::super::runtime_capability::runtime_state_directory(&runtime, &boot, true).unwrap();
    let prepared = prepare(&runtime, &boot).unwrap();
    assert_eq!(
        format!("{:?}", prepared.identity),
        "RecoveryIdentity(<redacted>)"
    );
    assert!(!producer_gone(&runtime, &boot).unwrap());
    publish_process(&runtime, &prepared, std::process::id()).unwrap();
    assert!(!producer_gone(&runtime, &boot).unwrap());
    assert!(recover(&runtime, &boot).is_ok()); // host retained handle, no listener worker needed
    forget(&boot).unwrap();
}

#[test]
fn recovery_adoption_does_not_start_workers_before_bootstrap_restrictions() {
    const CHILD: &str = "MSB_TEST_RECOVERY_ADOPTION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Thread counts are process-wide; run alone rather than racing other Rust tests.
        let name = format!(
            "{}::recovery_adoption_does_not_start_workers_before_bootstrap_restrictions",
            module_path!().split_once("::").unwrap().1
        );
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("runtime");
    crate::checkpoint::layout::initialize_new(&runtime).unwrap();
    let boot = rand::random();
    super::super::runtime_capability::runtime_state_directory(&runtime, &boot, true).unwrap();
    let prepared = prepare(&runtime, &boot).unwrap();
    let threads = || std::fs::read_dir("/proc/self/task").unwrap().count();
    let before = threads();
    let server = RecoveryServer::adopt(
        prepared.identity.clone(),
        &boot,
        prepared.listener.try_clone().unwrap(),
        prepared.reader.try_clone().unwrap(),
    )
    .unwrap();
    assert_eq!(threads(), before);
    drop(server);
    assert_eq!(threads(), before);
}

#[test]
fn rejected_ancillary_packets_close_every_received_descriptor() {
    const CHILD: &str = "MSB_TEST_RECOVERY_ANCILLARY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // FD counts are process-wide. Isolate this test from unrelated Rust
        // test threads opening files while the leak assertion is running.
        let name = format!(
            "{}::rejected_ancillary_packets_close_every_received_descriptor",
            module_path!().split_once("::").unwrap().1
        );
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let (sender, receiver) = pair();
    let descriptors = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let baseline = descriptors();
    for (rights, payload) in [(96, 1), (1, MAX_PACKET + 1), (2, 1)] {
        for _ in 0..64 {
            let bytes = vec![0_u8; payload];
            let mut vector = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let mut ancillary = [0_usize; 64];
            let mut message: libc::msghdr = unsafe { zeroed() };
            message.msg_iov = &mut vector;
            message.msg_iovlen = 1;
            message.msg_control = ancillary.as_mut_ptr().cast();
            message.msg_controllen =
                unsafe { libc::CMSG_SPACE((rights * size_of::<i32>()) as u32) } as _;
            unsafe {
                let header = libc::CMSG_FIRSTHDR(&message);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN((rights * size_of::<i32>()) as u32) as _;
                for index in 0..rights {
                    std::ptr::write_unaligned(
                        libc::CMSG_DATA(header).cast::<i32>().add(index),
                        sender.as_raw_fd(),
                    );
                }
                assert_eq!(
                    libc::sendmsg(sender.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
                    payload as isize
                );
            }
            let result = receive(&receiver);
            if rights == 2 {
                // Parsing a complete packet adopts all descriptors. Protocol
                // rejection then drops the entire packet, not just its first FD.
                let packet = result.unwrap();
                assert_eq!(packet.descriptors.len(), 2);
                for fd in &packet.descriptors {
                    assert_ne!(
                        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                        0
                    );
                }
                drop(packet);
            } else {
                assert!(result.is_err(), "truncated payload/control accepted");
            }
            assert_eq!(descriptors(), baseline, "received descriptors leaked");
        }
    }
}

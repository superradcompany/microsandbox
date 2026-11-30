use crate::*;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn fixture() -> JailPlan {
    use CapabilityAccess as A;
    use CapabilityPurpose as P;
    use DescriptorKind as K;

    let regular = K::RegularFile {
        min_bytes: 0,
        max_bytes: 256 * 1024,
    };
    let mut descriptors = Vec::new();
    for (slot, purpose, kind, access, inherit, digest) in [
        (0, P::Runtime, regular, A::ReadOnly, false, Some([1; 32])),
        (
            1,
            P::RuntimeConfig,
            regular,
            A::ReadOnly,
            true,
            Some([2; 32]),
        ),
        (2, P::RootFilesystem, K::Directory, A::ReadOnly, false, None),
        (
            3,
            P::BootstrapDirectory,
            K::Directory,
            A::ReadOnly,
            false,
            None,
        ),
        (4, P::AgentListener, K::UnixListener, A::Accept, true, None),
        (
            5,
            P::ControlListener,
            K::UnixListener,
            A::Accept,
            true,
            None,
        ),
        (
            6,
            P::BootstrapChannel,
            K::UnixStream,
            A::ReadWrite,
            true,
            None,
        ),
        (7, P::Journal, regular, A::ReadWrite, true, None),
        (8, P::ProjectionA, regular, A::ReadWrite, true, None),
        (9, P::ProjectionB, regular, A::ReadWrite, true, None),
        (
            10,
            P::Kvm,
            K::CharacterDevice { device: 2792 },
            A::ReadWrite,
            true,
            None,
        ),
        (11, P::Cgroup, K::Directory, A::ReadOnly, false, None),
    ] {
        descriptors.push(PlannedDescriptor {
            grant: DescriptorGrant {
                slot,
                identity: DescriptorIdentity {
                    device: 1,
                    inode: u64::from(slot) + 100,
                    owner: 1000,
                },
                kind,
                access,
            },
            purpose,
            inherit_into_runtime: inherit,
            digest,
        });
    }
    JailPlan {
        architecture: RuntimeArchitecture::Aarch64,
        plan_id: [1; 16],
        lineage_id: [2; 16],
        runtime_boot_id: [3; 16],
        runtime_bundle_digest: [4; 32],
        bootstrap_policy_digest: [5; 32],
        runtime_policy_digest: [6; 32],
        credentials: CredentialPlan::new(1000, 1000, &[1000, 27, 44]).unwrap(),
        limits: LimitPlan {
            memory_bytes: 1024 * 1024 * 1024,
            swap_bytes: 0,
            processes: 512,
            open_files: 1024,
            user_processes: 4096,
            locked_memory_bytes: 0,
        },
        descriptors,
        mounts: vec![
            CapabilityMount {
                slot: 0,
                target: "/bundle/msb".into(),
                read_only: true,
            },
            CapabilityMount {
                slot: 2,
                target: "/cap/2".into(),
                read_only: true,
            },
            CapabilityMount {
                slot: 3,
                target: "/cap/3".into(),
                read_only: false,
            },
        ],
        environment: vec![EnvironmentGrant::LocaleC, EnvironmentGrant::TimezoneUtc],
    }
}

#[test]
fn exact_execution_root_and_immutable_loader_aliases_do_not_grant_ancestors() {
    let mut plan = fixture();
    plan.descriptors[3].purpose = CapabilityPurpose::ExecutionStorage;
    plan.mounts[2].target = "/home/test/sandboxes/one".into();
    plan.validate().unwrap();
    for target in [
        "/",
        "/home",
        "/home/test",
        "/proc/self/fd",
        "/dev/shm/object",
        "/bundle/private/root",
    ] {
        let mut invalid = plan.clone();
        invalid.mounts[2].target = target.into();
        assert!(invalid.validate().is_err(), "accepted {target}");
    }
    let mut member = plan.descriptors[0].clone();
    member.grant.slot = 12;
    member.grant.identity.inode += 100;
    member.purpose = CapabilityPurpose::BundleMember;
    plan.descriptors.push(member);
    plan.mounts.push(CapabilityMount {
        slot: 12,
        target: "/lib64/ld-linux-x86-64.so.2".into(),
        read_only: true,
    });
    plan.validate().unwrap();
    assert_eq!(JailPlan::decode(&plan.encode().unwrap()).unwrap(), plan);
    for target in [
        "/etc/ld.so.preload",
        "/proc/self/mem",
        "/lib64/../etc/passwd",
    ] {
        let mut invalid = plan.clone();
        invalid.mounts.last_mut().unwrap().target = target.into();
        assert!(invalid.validate().is_err());
    }
    plan.mounts.last_mut().unwrap().read_only = false;
    assert!(plan.validate().is_err());
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn only_readonly_memory_file_may_overlay_own_execution_tree() {
    let mut plan = fixture();
    plan.descriptors[3].purpose = CapabilityPurpose::ExecutionStorage;
    plan.mounts[2].target = "/home/test/sandboxes/one".into();
    let mut memory = plan.descriptors[0].clone();
    memory.grant.slot = 12;
    memory.grant.identity.inode = 900;
    memory.digest = None;
    memory.purpose = CapabilityPurpose::MemoryBacking;
    plan.descriptors.push(memory);
    plan.mounts.push(CapabilityMount {
        slot: 12,
        target: "/home/test/sandboxes/one/branch/ram".into(),
        read_only: true,
    });
    plan.validate().unwrap();
    assert_eq!(JailPlan::decode(&plan.encode().unwrap()).unwrap(), plan);
    let mut writable = plan.clone();
    writable.mounts.last_mut().unwrap().read_only = false;
    assert!(writable.validate().is_err());
    for purpose in [
        CapabilityPurpose::Bind,
        CapabilityPurpose::ImageBacking,
        CapabilityPurpose::ExecutionStorage,
    ] {
        let mut wrong = plan.clone();
        wrong.descriptors.last_mut().unwrap().purpose = purpose;
        assert!(wrong.validate().is_err());
    }
}

#[test]
#[cfg(target_os = "linux")]
fn live_plan_admission_checks_immutable_bytes_not_just_manifest_fields() {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    use sha2::{Digest, Sha256};

    let directory = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let bootstrap = tempfile::tempdir().unwrap();
    let cgroup = tempfile::tempdir().unwrap();
    let runtime = SealedPlan::create(b"runtime bytes").unwrap();
    let config = SealedPlan::create(b"config bytes").unwrap();
    let agent = UnixListener::bind(directory.path().join("agent")).unwrap();
    let control = UnixListener::bind(directory.path().join("control")).unwrap();
    let (channel, _peer) = UnixStream::pair().unwrap();
    // This is input admission, not a launch. A declared /dev/null character device and ordinary
    // directory exercise object matching; only a future enforcing launcher can validate KVM and
    // cgroup delegation. Do not present this fixture as a confined VM or an executable bundle.
    let mut files = vec![
        File::open(format!("/proc/self/fd/{}", runtime.file().as_raw_fd())).unwrap(),
        File::open(format!("/proc/self/fd/{}", config.file().as_raw_fd())).unwrap(),
        File::open(root.path()).unwrap(),
        File::open(bootstrap.path()).unwrap(),
        File::from(OwnedFd::from(agent)),
        File::from(OwnedFd::from(control)),
        File::from(OwnedFd::from(channel)),
        tempfile::tempfile().unwrap(),
        tempfile::tempfile().unwrap(),
        tempfile::tempfile().unwrap(),
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap(),
        File::open(cgroup.path()).unwrap(),
    ];
    let mut plan = fixture();
    for (entry, file) in plan.descriptors.iter_mut().zip(&files) {
        entry.grant.identity = DescriptorIdentity::capture(file.as_fd()).unwrap();
    }
    plan.descriptors[0].digest = Some(Sha256::digest(b"runtime bytes").into());
    plan.descriptors[1].digest = Some(Sha256::digest(b"config bytes").into());
    plan.descriptors[10].grant.kind = DescriptorKind::CharacterDevice {
        device: files[10].metadata().unwrap().rdev(),
    };
    let check = |plan: &JailPlan, files: &[File]| {
        let received = files
            .iter()
            .enumerate()
            .map(|(slot, file)| (slot as u16, file.as_fd()))
            .collect::<Vec<_>>();
        plan.validate_descriptors(&received)
    };
    assert_eq!(check(&plan, &files), Ok(()));

    plan.descriptors[0].digest = Some([99; 32]);
    assert_eq!(check(&plan, &files), Err(AdmissionError::ContentDigest));
    plan.descriptors[0].digest = Some(Sha256::digest(b"runtime bytes").into());

    let mut mutable = tempfile::NamedTempFile::new().unwrap();
    mutable.write_all(b"runtime bytes").unwrap();
    files[0] = File::open(mutable.path()).unwrap();
    plan.descriptors[0].grant.identity = DescriptorIdentity::capture(files[0].as_fd()).unwrap();
    assert_eq!(check(&plan, &files), Err(AdmissionError::MutableContent));
}

#[test]
fn deterministic_plan_round_trip_and_redacted_debug() {
    let plan = fixture();
    let bytes = plan.encode().unwrap();
    let golden = include_str!("../tests/fixtures/plan-v1.hex").trim();
    let encoded_hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(encoded_hex, golden);
    assert_eq!(JailPlan::decode(&bytes).unwrap(), plan);
    assert_eq!(JailPlan::decode(&bytes).unwrap().encode().unwrap(), bytes);
    assert_eq!(&bytes[..4], &[0x8e, 0x01, 0x00, 0x01]);
    assert_eq!(format!("{plan:?}"), "JailPlan { .. }");
    assert_eq!(EnvironmentGrant::LocaleC.pair(), ("LANG", "C"));
    assert_eq!(EnvironmentGrant::TimezoneUtc.pair(), ("TZ", "UTC"));
}

#[test]
fn every_truncation_and_trailing_byte_is_rejected() {
    let bytes = fixture().encode().unwrap();
    for end in 0..bytes.len() {
        assert!(JailPlan::decode(&bytes[..end]).is_err(), "prefix {end}");
    }
    for extra in [0, 0xff, 0x80] {
        let mut input = bytes.clone();
        input.push(extra);
        assert_eq!(JailPlan::decode(&input), Err(AdmissionError::PlanEncoding));
    }
}

#[test]
fn malformed_cbor_never_becomes_a_default_plan() {
    for bytes in [
        vec![0xbf, 0xff],
        vec![0x9f, 0xff],
        vec![0xf6],
        vec![0x8e; 4000],
        vec![0xdb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(JailPlan::decode(&bytes).is_err());
    }
    assert_eq!(
        JailPlan::decode(&vec![0; MAX_PLAN_BYTES + 1]),
        Err(AdmissionError::PlanSize)
    );
    let bytes = fixture().encode().unwrap();
    let mut overlong = vec![0x98, 14];
    overlong.extend_from_slice(&bytes[1..]);
    assert_eq!(
        JailPlan::decode(&overlong),
        Err(AdmissionError::PlanEncoding)
    );
    let mut overlong = bytes[..1].to_vec();
    overlong.extend_from_slice(&[0x18, 1]);
    overlong.extend_from_slice(&bytes[2..]);
    assert_eq!(
        JailPlan::decode(&overlong),
        Err(AdmissionError::PlanEncoding)
    );
    for index in [1, 2, 3] {
        let mut unknown = bytes.clone();
        unknown[index] = 23;
        assert_eq!(JailPlan::decode(&unknown), Err(AdmissionError::PlanVersion));
    }
}

#[test]
fn bounded_receipt_grants_include_mapping_and_projection_headers() {
    for (purpose, extent) in [
        (CapabilityPurpose::Journal, 4096 + 64 * 1024 * 1024),
        (CapabilityPurpose::ProjectionA, 4096 + 64 + 256 * 1024),
        (CapabilityPurpose::ProjectionB, 4096 + 64 + 256 * 1024),
    ] {
        let mut plan = fixture();
        let entry = plan
            .descriptors
            .iter_mut()
            .find(|entry| entry.purpose == purpose)
            .unwrap();
        entry.grant.kind = DescriptorKind::RegularFile {
            min_bytes: extent,
            max_bytes: extent,
        };
        plan.validate().unwrap();
        let entry = plan
            .descriptors
            .iter_mut()
            .find(|entry| entry.purpose == purpose)
            .unwrap();
        entry.grant.kind = DescriptorKind::RegularFile {
            min_bytes: extent,
            max_bytes: extent + 1,
        };
        assert!(plan.validate().is_err());
    }
}

#[test]
fn exact_required_capabilities_cannot_be_omitted_or_duplicated() {
    let plan = fixture();
    for index in 0..plan.descriptors.len() {
        let mut missing = plan.clone();
        missing.descriptors.remove(index);
        assert!(missing.validate().is_err(), "missing descriptor {index}");
        let mut bad = plan.clone();
        bad.descriptors[index].inherit_into_runtime ^= true;
        assert!(bad.validate().is_err(), "inheritance {index}");
    }
    let mut duplicate = plan.clone();
    duplicate.descriptors[5].grant.slot = 4;
    assert!(duplicate.validate().is_err());
    let mut reordered = plan.clone();
    reordered.descriptors.swap(0, 1);
    assert!(reordered.validate().is_err());
    let mut duplicate = plan;
    duplicate.descriptors[5].purpose = CapabilityPurpose::AgentListener;
    assert!(duplicate.validate().is_err());
}

#[test]
fn mount_destinations_cannot_expose_ambient_paths_or_shadow_each_other() {
    for target in [
        "/",
        "/home/user",
        "/proc",
        "/cap/2/../3",
        "/cap//2",
        "/cap/2/",
        "/cap/./2",
        "cap/2",
        "/cap/2\0",
        "/bundle/../../etc",
        "/cap/3",
    ] {
        let mut plan = fixture();
        plan.mounts[1].target = target.into();
        assert!(plan.validate().is_err(), "target {target:?}");
    }
    let mut plan = fixture();
    plan.mounts[0].read_only = false;
    assert!(plan.validate().is_err());
    let mut plan = fixture();
    plan.mounts.push(plan.mounts[1].clone());
    assert!(plan.validate().is_err());
    let mut plan = fixture();
    plan.mounts[1].slot = 11;
    plan.mounts[1].target = "/cap/11".into();
    assert!(
        plan.validate().is_err(),
        "cgroup directory must not enter the jail"
    );
    let mut plan = fixture();
    plan.mounts.remove(2);
    assert!(plan.validate().is_err(), "no unused projection grants");
}

#[test]
fn immutable_resources_require_digests_and_exact_access() {
    for index in [0, 1] {
        let mut plan = fixture();
        plan.descriptors[index].digest = None;
        assert!(plan.validate().is_err());
        let mut plan = fixture();
        plan.descriptors[index].digest = Some([0; 32]);
        assert!(plan.validate().is_err());
        let mut plan = fixture();
        plan.descriptors[index].grant.access = CapabilityAccess::ReadWrite;
        assert!(plan.validate().is_err());
    }
    let mut plan = fixture();
    plan.descriptors[7].digest = Some([8; 32]);
    assert!(
        plan.validate().is_err(),
        "mutable journal must not claim a fixed content digest"
    );
    let mut plan = fixture();
    plan.runtime_bundle_digest = [0; 32];
    assert!(plan.validate().is_err());
    let mut plan = fixture();
    plan.runtime_boot_id = [0; 16];
    assert!(plan.validate().is_err());
}

#[test]
fn mutable_aliases_and_raw_directory_inheritance_are_rejected() {
    let mut plan = fixture();
    plan.descriptors[8].grant.identity = plan.descriptors[7].grant.identity;
    assert!(plan.validate().is_err());
    let mut plan = fixture();
    plan.descriptors[3].grant.identity = plan.descriptors[2].grant.identity;
    assert!(
        plan.validate().is_err(),
        "same directory cannot be projected RO and RW"
    );
    let mut plan = fixture();
    plan.descriptors[2].inherit_into_runtime = true;
    assert!(plan.validate().is_err());
}

#[test]
fn limits_and_collection_bounds_are_enforced_before_encoding() {
    let mut plan = fixture();
    plan.limits.memory_bytes = 0;
    assert!(plan.encode().is_err());
    let mut plan = fixture();
    plan.limits.swap_bytes = u64::MAX;
    assert!(plan.encode().is_err());
    let mut plan = fixture();
    plan.limits.processes = 0;
    assert!(plan.encode().is_err());
    let mut plan = fixture();
    plan.limits.open_files = 2;
    assert!(plan.encode().is_err());
    let mut plan = fixture();
    plan.environment = vec![EnvironmentGrant::LocaleC; MAX_ENVIRONMENT_GRANTS + 1];
    assert_eq!(plan.encode(), Err(AdmissionError::PlanBounds));
    let mut plan = fixture();
    plan.mounts[0].target = "a".repeat(MAX_PLAN_STRING_BYTES + 1);
    assert_eq!(plan.encode(), Err(AdmissionError::PlanBounds));
    let mut plan = fixture();
    plan.descriptors = vec![plan.descriptors[0].clone(); MAX_DESCRIPTORS + 1];
    assert_eq!(plan.encode(), Err(AdmissionError::PlanBounds));
    let mut plan = fixture();
    plan.credentials =
        CredentialPlan::new(1000, 1000, &vec![u32::MAX - 1; MAX_SUPPLEMENTARY_GROUPS]).unwrap();
    assert_eq!(plan.encode(), Err(AdmissionError::PlanSize));
}

#[test]
fn semantic_validation_precedes_any_descriptor_inspection() {
    let mut plan = fixture();
    plan.mounts[0].target = "/etc/passwd".into();
    assert_eq!(
        plan.validate_descriptors(&[]),
        Err(AdmissionError::PlanPolicy)
    );
    assert_eq!(
        fixture().validate_descriptors(&[]),
        Err(AdmissionError::DescriptorSet)
    );
}

#[test]
fn byte_mutations_either_reject_or_round_trip_canonically() {
    let bytes = fixture().encode().unwrap();
    for index in 0..bytes.len() {
        for value in [0, 0x17, 0x18, 0x1b, 0x80, 0x9f, 0xa0, 0xf6, 0xff] {
            let mut mutated = bytes.clone();
            mutated[index] = value;
            if let Ok(plan) = JailPlan::decode(&mutated) {
                assert_eq!(plan.encode().unwrap(), mutated, "offset {index}");
            }
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn sealed_plan_decodes_only_after_kernel_seal_admission() {
    let plan = fixture();
    let sealed = SealedPlan::create(&plan.encode().unwrap()).unwrap();
    assert_eq!(JailPlan::from_sealed(&sealed).unwrap(), plan);
    let invalid = SealedPlan::create(b"not cbor").unwrap();
    assert!(JailPlan::from_sealed(&invalid).is_err());
}

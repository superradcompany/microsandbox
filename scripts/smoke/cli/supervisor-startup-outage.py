#!/usr/bin/env python3
"""Kill the owned supervisor after durable launch admission, before a real guest boots.

This uses only ordinary process observation and signals on harness-owned processes, never
production fault hooks, ptrace, changed security policy, or injected runtime descriptors.
The intercepted process must have closed its receipt files but not created a KVM VM yet;
missing that narrow window is a test failure, not evidence of crash recovery.
"""

import argparse
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import time


def wait_for(predicate, description, timeout=30, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("timed out: " + description)


def process_stat(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"state": fields[0], "parent": int(fields[1]), "start_ticks": int(fields[19])}


def descriptor_targets(pid):
    result = {}
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            result[int(entry.name)] = os.readlink(entry)
        except FileNotFoundError:
            # A running process can legitimately close a descriptor during enumeration.
            continue
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ["binary", "baseline", "agent", "firmware", "output"]:
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--image", default="alpine:3.21")
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument("--invalid-workdir", action="store_true",
                         help="Independent negative case: recover a ready create with /etc/passwd as workdir")
    variant.add_argument("--restore", action="store_true",
                         help="Recover an interrupted full CoW-memory restore, preserving its RAM marker")
    args = parser.parse_args()
    for key in ["binary", "baseline", "agent", "firmware"]:
        setattr(args, key, getattr(args, key).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location("parity", Path(__file__).with_name("supervisor-parity.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    wire_spec = importlib.util.spec_from_file_location("probe_wire", Path(__file__).with_name("transport_tcp.py"))
    wire = importlib.util.module_from_spec(wire_spec)
    wire_spec.loader.exec_module(wire)
    suite = module.Suite(args, "candidate-supervised", args.binary)
    name = "startup-outage"
    suite.names.add(name)
    coordination = suite.root / "coordination"
    coordination.mkdir()
    service_log = (suite.output / "supervisor-process.log").open("ab")
    launch_log = (suite.output / "launch-client.log").open("ab")
    service = None
    launcher = None
    runtime_fd = None
    runtime_stopped = False
    record = None
    observations = {}
    operation_kind = "snapshot.restore" if args.restore else "sandbox.create"

    def save_observations():
        (suite.output / "observations.json").write_text(json.dumps(observations, indent=2) + "\n")

    def start_supervisor():
        nonlocal service
        service = subprocess.Popen([str(args.binary), "supervisor", "serve"], env=suite.env,
                                   cwd=suite.root, stdin=subprocess.DEVNULL,
                                   stdout=service_log, stderr=service_log)
        def ready():
            assert service.poll() is None, "owned supervisor exited before readiness"
            return subprocess.run([str(args.binary), "supervisor", "status", "--json"],
                                  env=suite.env, cwd=suite.root, capture_output=True,
                                  timeout=5).returncode == 0
        wait_for(ready, "explicit supervisor readiness")
        observations.setdefault("supervisor_pids", []).append(service.pid)
        save_observations()

    def row():
        database = suite.home / "db/msb.db"
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as db:
            found = db.execute(
                "SELECT sr.process_identity FROM supervisor_run sr JOIN run r ON r.id=sr.run_id "
                "JOIN sandbox s ON s.id=r.sandbox_id WHERE s.name=? ORDER BY r.id DESC LIMIT 1",
                (name,)).fetchone()
        if found is None:
            return None
        assert found[0].startswith(b"MSBHOST1"), "launch did not use the prepared host path"
        return json.loads(found[0][8:])

    def reservations():
        with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
            return db.execute(
                "SELECT resource_kind,allocation_id FROM supervisor_resource_reservation "
                "WHERE run_id=? AND sandbox_lineage_id=? AND runtime_boot_id=? ORDER BY resource_kind",
                (record["run_id"], bytes(record["lineage"]), bytes(record["boot"]))).fetchall()

    def verify_owned_runtime():
        assert record is not None and runtime_fd is not None
        assert not select.select([runtime_fd], [], [], 0)[0], "the exact runtime exited"
        process = record["process"]
        assert process_stat(process["pid"])["start_ticks"] == process["start_ticks"], "PID birth changed"
        assert Path("/proc/sys/kernel/random/boot_id").read_text().strip() == process["host_boot"]
        argv = Path(f"/proc/{process['pid']}/cmdline").read_bytes().split(b"\0")
        assert b"--prepared-host" in argv and name.encode() in argv and b"machine" in argv
        return process["pid"]

    def signal_runtime(value):
        verify_owned_runtime()
        signal.pidfd_send_signal(runtime_fd, value)

    def prepare_restore():
        source = "restore-source"
        suite.create(source, "--no-net", "--tmpfs", "/ram:16M")
        suite.guest("printf preserved-ram > /ram/outage-marker; printf preserved-disk > /root/outage-marker; sync", source)
        suite.command("snapshot", "create", "full", "--sandbox", source, "--group", "outage", "--full")
        with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
            pid = db.execute("SELECT r.pid FROM run r JOIN sandbox s ON s.id=r.sandbox_id WHERE s.name=? ORDER BY r.id DESC LIMIT 1", (source,)).fetchone()[0]
        with closing(os.fdopen(os.pidfd_open(pid), "rb", buffering=0)) as process:
            suite.command("stop", source, "--timeout", "20")
            assert select.select([process.fileno()], [], [], 0)[0], "snapshot source did not exit before restore"
        cache = suite.home / "cache/memory/snapshots"
        assert not list(cache.glob("*.ram")), "restore fixture already populated the CoW cache"
        # This is outside the child's owned checkpoint closure. Recovery may only remove
        # its consumed closure, never an arbitrary unrelated path.
        (suite.root / "unrelated-sentinel").write_text("retain-unrelated")
        observations["snapshot_source_stopped"] = True
        save_observations()

    def restore_state():
        with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
            row = db.execute("SELECT config,creation_state FROM sandbox WHERE name=?", (name,)).fetchone()
        assert row is not None
        return json.loads(row[0]).get("checkpoint_restore"), row[1]

    def cow_cache_identity():
        return [(path.name, path.stat().st_dev, path.stat().st_ino, path.stat().st_size)
                for path in sorted((suite.home / "cache/memory/snapshots").glob("*.ram"))]

    def assert_no_pressure_capability():
        assert args.restore and not record["coordinated_writeback"] and record["writeback_maximum"] is None
        # Fixed descriptor numbers are only bootstrap slots; an unused number may later
        # be reused. Inspect the admitted object manifest and actual backing, not fd 88.
        path = Path(record["runtime_dir"]).parent / "supervised-runs" / bytes(record["boot"]).hex() / "logs.recovery"
        with path.open("rb") as stream:
            raw = stream.read(4097)
        assert len(raw) <= 4096
        identity = json.loads(raw)["identity"]
        assert identity["boot"] == record["boot"] and identity.get("pressure") is None
        assert not any("memfd:msb-pressure" in target for target in descriptor_targets(verify_owned_runtime()).values())
        assert not any(kind == "writeback" for kind, _ in reservations())

    def intercept_boot():
        nonlocal launcher, record, runtime_fd, runtime_stopped
        workload = "printf startup-outage-ready > /coord/ready; while :; do date +%s > /coord/heartbeat; sleep 1; done"
        invocation = [str(args.binary), "create" if args.invalid_workdir else "run", args.image, "--name", name,
                      "--supervised", "--require-running", "--cpus", "1", "--memory", "256M",
                      "--max-memory", "512M", "--root-disk", "128M", "--no-net"]
        if args.restore:
            invocation = [str(args.binary), "restore", "outage:full", "--cow-mem", "--name", name,
                          "--no-net", "--supervised", "--require-running"]
        elif args.invalid_workdir:
            # No startup command: agent readiness cannot hide a failed chdir in a workload.
            invocation.extend(["--workdir", "/etc/passwd"])
        else:
            invocation.extend(["--detach", "--mount-dir", f"{coordination}:/coord",
                               "--", "sh", "-c", workload])
        launcher = subprocess.Popen(invocation, env=suite.env, cwd=suite.root,
                                    stdin=subprocess.DEVNULL, stdout=launch_log, stderr=launch_log)
        observations["launch_argv"] = invocation
        observations["launch_client_pid"] = launcher.pid
        # Reuse one read-only connection while polling the commit; no CLI lookup can autostart.
        with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                assert launcher.poll() is None, "launch client exited before interception"
                found = db.execute(
                    "SELECT sr.process_identity FROM supervisor_run sr JOIN run r ON r.id=sr.run_id "
                    "JOIN sandbox s ON s.id=r.sandbox_id WHERE s.name=? AND r.pid IS NOT NULL "
                    "ORDER BY r.id DESC LIMIT 1", (name,)).fetchone()
                if found:
                    assert found[0].startswith(b"MSBHOST1")
                    record = json.loads(found[0][8:])
                    if record["process"] is not None:
                        break
                time.sleep(0.0001)
            else:
                raise AssertionError("host did not commit a runtime process")
        pid = record["process"]["pid"]
        runtime_fd = os.pidfd_open(pid)
        verify_owned_runtime()
        assert process_stat(pid)["parent"] == service.pid, "runtime is not the owned supervisor's child"
        public = Path(record["agent_endpoint"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            assert not public.exists(), "missed interception: endpoint already public"
            try:
                for number in [92, 93, 94]:
                    os.readlink(f"/proc/{pid}/fd/{number}")
            except FileNotFoundError:
                # Require all three handles closed, not an intermediate mapping step.
                if all(not Path(f"/proc/{pid}/fd/{number}").exists() for number in [92, 93, 94]):
                    signal_runtime(signal.SIGSTOP)
                    runtime_stopped = True
                    break
            time.sleep(0.0001)
        else:
            raise AssertionError("receipt handles were not closed before readiness")
        wait_for(lambda: process_stat(pid)["state"] == "T", "runtime SIGSTOP", timeout=3, interval=0.001)
        targets = descriptor_targets(pid)
        mappings = Path(f"/proc/{pid}/maps").read_text()
        assert all(number not in targets for number in [92, 93, 94])
        assert "runtime.journal" in mappings, "receipt mapping not established"
        assert not public.exists(), "missed interception: endpoint became public"
        assert not any("kvm-vm" in target or "kvm-vcpu" in target for target in targets.values()), "missed interception: KVM VM already constructed"
        assert not (coordination / "ready").exists(), "guest already reached workload readiness"
        held = reservations()
        if record["coordinated_writeback"]:
            assert any(kind == "writeback" for kind, _ in held), "no durable writeback reservation"
            assert record["writeback_maximum"] is not None and 88 in targets
        else:
            # Full QCOW restores have no raw coordinated-writeback head. This is an
            # explicit recorded mode, not permission to skip a missing pressure grant.
            assert_no_pressure_capability()
        observations["intercepted"] = {
            "pid": pid, "run_id": record["run_id"], "boot": record["boot"],
            "process_start_ticks": record["process"]["start_ticks"],
            "receipt_handles_closed": True, "receipt_mapping_present": True,
            "kvm_vm_absent": True, "public_endpoint_absent": True,
            "reservations": held,
            "coordinated_writeback": record["coordinated_writeback"],
        }
        if args.restore:
            restore, creation = restore_state()
            assert restore is not None and creation == "prepared", "restore discriminator missing before activation"
            cached = cow_cache_identity()
            assert cached, "CoW restore did not prepare pinned RAM backing"
            observations["restore_before_outage"] = {"checkpoint_restore_present": True, "creation_state": creation}
            observations["cow_cache_identity"] = cached
        save_observations()

    def crash_before_ready():
        nonlocal service, launcher, runtime_stopped
        verify_owned_runtime()
        # The requester cannot reconnect or replay while its supervisor is absent. It never
        # owns this runtime; the admitted operation and process belong to the supervisor.
        assert launcher.poll() is None
        launcher.kill()
        launcher.wait(timeout=5)
        launcher = None
        assert service.poll() is None
        service.kill()
        service.wait(timeout=5)
        service = None
        assert reservations() == [tuple(item) for item in observations["intercepted"]["reservations"]]
        signal_runtime(signal.SIGCONT)
        runtime_stopped = False
        if args.invalid_workdir or args.restore:
            # A create has no workload heartbeat. Read-only protocol observations through
            # the exact peer's staged listeners prove that its actual guest reached Ready.
            probe_endpoints(staged=True)
        else:
            # No CLI lookup during the outage: scratch files observe the existing workload.
            def guest_ready():
                verify_owned_runtime()
                return (coordination / "ready").exists()
            wait_for(guest_ready, "guest boots while supervisor is actually absent", timeout=30)
            heartbeat = (coordination / "heartbeat").read_text()
            wait_for(lambda: (coordination / "heartbeat").read_text() != heartbeat,
                     "guest keeps running without supervisor", timeout=5)
        assert not Path(record["agent_endpoint"]).exists(), "public endpoint appeared without its host owner"
        if args.restore:
            restore, creation = restore_state()
            assert restore is not None and creation == "prepared", "runtime cleared host restore ownership during outage"
        observations["guest_booted_during_outage"] = True
        save_observations()

    def recover_same_run():
        start_supervisor()
        wait_for(lambda: Path(record["agent_endpoint"]).exists(), "boot-authenticated endpoint recovery", timeout=30)
        current = row()
        for field in ["run_id", "boot", "lineage", "process"]:
            assert current[field] == record[field], f"runtime was replaced: {field}"
        verify_owned_runtime()
        assert reservations() == [tuple(item) for item in observations["intercepted"]["reservations"]]
        probe_endpoints()

    def probe_endpoints(staged=False):
        # These are read-only typed protocol probes, deliberately independent of catalog
        # publication: a responsive guest must not masquerade as a completed create.
        def receive(connection, size):
            body = bytearray()
            while len(body) < size:
                block = connection.recv(size - len(body))
                assert block, "peer closed before complete frame"
                body.extend(block)
            return bytes(body)
        def message(connection):
            size = struct.unpack(">I", receive(connection, 4))[0]
            assert 5 <= size <= wire.MAX_FRAME
            raw = receive(connection, size)
            return struct.unpack(">IB", raw[:5]), wire.uncbor(raw[5:])
        def connect(path):
            connection = socket.socket(socket.AF_UNIX)
            try:
                connection.settimeout(30 if staged else 5)
                connection.connect(str(path))
                pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                assert pid == verify_owned_runtime() and uid == os.getuid(), "endpoint belongs to another process"
                return connection
            except BaseException:
                connection.close()
                raise
        agent_path = Path(record["agent_endpoint"])
        control_path = agent_path.with_name("control.sock")
        if staged:
            agent_path, control_path = agent_path.with_suffix(".new"), control_path.with_suffix(".new")
        with connect(control_path) as control:
            control.sendall(wire.frame(0, 1, "control.hello", dict(
                protocol="msb.control", min_generation=3, max_generation=3,
                max_frame_size=wire.MAX_FRAME, max_in_flight=1)))
            (identifier, _), welcome = message(control)
            assert identifier == 0 and welcome["t"] == "control.welcome"
            selected = wire.uncbor(welcome["p"])
            assert selected["generation"] == 3 and selected["protocol"] == "msb.control"
            control.sendall(wire.frame(1, 3, "control.runtime.state", {}))
            (identifier, _), reply = message(control)
            assert identifier == 1 and reply["t"] == "control.runtime.state"
            state = wire.uncbor(reply["p"])
            assert state["runtime_boot_id"] == "boot_" + bytes(record["boot"]).hex()
            assert state["lifecycle"] == "running"
            observations["typed_control_state"] = state
        with connect(agent_path) as agent:
            minimum, maximum = struct.unpack(">II", receive(agent, 8))
            assert 0 < minimum < maximum
            _, ready = message(agent)
            assert ready["t"] == "core.ready"
            agent.sendall(wire.frame(minimum, ready["v"], "core.ping", {}))
            (identifier, _), reply = message(agent)
            assert identifier == minimum and reply["t"] == "core.pong"
            assert wire.uncbor(reply["p"]) == {}
        observations["typed_agent_ping"] = True
        save_observations()

    def metrics_and_pressure():
        pid = verify_owned_runtime()
        handoff = record["metrics"]
        assert handoff is not None
        metrics_path = Path("/dev/shm") / handoff["shm_name"].lstrip("/")
        def host_metric():
            # Observe the host-published slot, not the runtime's isolated sample. The
            # equal-even seqlock and exact generation/run/PID prevent accepting torn or
            # reused data while catalog finalization is independently tested below.
            with metrics_path.open("rb", buffering=0) as stream:
                header = os.pread(stream.fileno(), 32, 0)
                assert header[:8] == b"MSBMET01"
                version, header_len, slot_len, capacity = struct.unpack_from("<IIII", header, 8)
                assert (version, header_len, slot_len) == (3, 256, 512) and handoff["slot"] < capacity
                offset = header_len + handoff["slot"] * slot_len
                before = os.pread(stream.fileno(), 8, offset + 16)
                slot = os.pread(stream.fileno(), slot_len, offset)
                after = os.pread(stream.fileno(), 8, offset + 16)
                if before != after or int.from_bytes(before, "little") % 2:
                    return None
                assert struct.unpack_from("<I", slot, 0)[0] == 2
                assert struct.unpack_from("<Q", slot, 8)[0] == handoff["generation"]
                assert struct.unpack_from("<iii", slot, 24) == (record["sandbox_id"], record["run_id"], pid)
                sampled_at = struct.unpack_from("<q", slot, 48)[0]
                return sampled_at if sampled_at > 0 else None
        wait_for(lambda: host_metric() is not None, "host metrics after replacement", timeout=15)
        first = host_metric()
        def pressure_fresh():
            verify_owned_runtime()
            with Path(f"/proc/{pid}/fd/88").open("rb") as stream:
                magic, boot, maximum, sequence, timestamp, target = struct.unpack("<8s16sQQQQ", stream.read(56))
            assert magic == b"MSBPRS01" and boot == bytes(record["boot"])
            assert maximum > 0 and 0 < target <= maximum
            return sequence % 2 == 0 and 0 <= time.monotonic_ns() - timestamp < 2_000_000_000
        if record["coordinated_writeback"]:
            wait_for(pressure_fresh, "same pressure object's host publications")
            observations["pressure_recovery"] = "same read-only channel, fresh host publications"
        else:
            assert_no_pressure_capability()
            observations["pressure_recovery"] = "recorded noncoordinated QCOW mode; no pressure handle or reservation"
        def advanced_metrics():
            sampled_at = host_metric()
            return sampled_at is not None and sampled_at > first
        wait_for(advanced_metrics, "metrics advance without VM replacement", timeout=5)
        observations["recovered_host_services"] = True
        save_observations()

    def complete_create():
        def published():
            verify_owned_runtime()
            with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
                status = db.execute("SELECT status,creation_state FROM sandbox WHERE name=?", (name,)).fetchone()
                operation = db.execute("SELECT lifecycle,phase FROM supervisor_operation WHERE sandbox_name=? AND kind=? ORDER BY created_at DESC LIMIT 1", (name, operation_kind)).fetchone()
            observations["create_recovery_catalog"] = {"sandbox": status, "operation": operation}
            save_observations()
            return status == ("Running", None) and operation is not None and operation[0] == "succeeded"
        wait_for(published, "same boot completes host validation and admitted create", timeout=30)
        suite.command("ping", name)
        if args.restore:
            suite.guest('test "$(cat /ram/outage-marker)" = preserved-ram; test "$(cat /root/outage-marker)" = preserved-disk; printf restored-same-guest', name, contains="restored-same-guest")
            assert restore_state() == (None, None), "successful restore retained its creation discriminator"
            with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
                active = db.execute("SELECT active_config FROM sandbox WHERE name=?", (name,)).fetchone()[0]
            assert active is not None and json.loads(active).get("checkpoint_restore") is None, "active configuration retained restore construction intent"
            assert cow_cache_identity() == [tuple(item) for item in observations["cow_cache_identity"]], "recovery replaced pinned CoW RAM backing"
            assert (suite.root / "unrelated-sentinel").read_text() == "retain-unrelated"
            observations["restore_completed"] = {"ram_marker_preserved": True, "disk_marker_preserved": True,
                                                 "desired_and_active_discriminators_cleared": True, "cow_backing_unchanged": True,
                                                 "unrelated_sentinel_preserved": True}
            save_observations()
        else:
            suite.guest('test "$(cat /coord/ready)" = startup-outage-ready; printf same-guest', name, contains="same-guest")
        suite.command("metrics", name, "--format", "json")

    def refuse_invalid_create():
        def refused():
            verify_owned_runtime()
            with closing(sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True)) as db:
                status = db.execute("SELECT status,creation_state FROM sandbox WHERE name=?", (name,)).fetchone()
                operation = db.execute("SELECT lifecycle,phase,terminal_result_or_error FROM supervisor_operation WHERE sandbox_name=? AND kind='sandbox.create' ORDER BY created_at DESC LIMIT 1", (name,)).fetchone()
            assert status == ("Starting", "prepared"), "invalid creation was published or recovery ownership disappeared"
            assert operation is not None and operation[0] != "succeeded", "invalid creation reported success"
            specific_refusal = operation[2] is not None and b"workdir is not a validated directory" in operation[2]
            observations["invalid_create_recovery"] = {
                "sandbox": status, "operation": operation[:2], "workdir_validation_refusal": specific_refusal,
            }
            save_observations()
            return operation[0] == "failed" and specific_refusal
        wait_for(refused, "actual guest workdir validation refuses non-directory after recovery", timeout=30)
        assert reservations() == [tuple(item) for item in observations["intercepted"]["reservations"]]
        probe_endpoints()

    def stop_releases():
        suite.command("stop", name, "--timeout", "20")
        assert select.select([runtime_fd], [], [], 0)[0], "stop returned before exact process exit"
        assert not reservations(), "stop returned before durable reservation retirement"
        assert not Path(record["agent_endpoint"]).exists(), "terminal endpoint remains published"

    try:
        suite.case("supervisor_start", "Start only an explicitly test-owned supervisor", start_supervisor)
        if args.restore:
            suite.case("prepare_full_restore", "Capture disk/RAM markers and stop the source before a cold-cache CoW restore", prepare_restore, ["supervisor_start"])
        suite.case("intercept_admitted_boot", "Stop exact admitted child after receipt mapping and before KVM VM construction", intercept_boot,
                   ["prepare_full_restore" if args.restore else "supervisor_start"])
        suite.case("boot_during_supervisor_outage", "Kill requester and supervisor; same admitted VM boots and runs during outage", crash_before_ready, ["intercept_admitted_boot"])
        suite.case("recover_same_boot", "Replacement supervisor publishes the same boot's authenticated endpoints", recover_same_run, ["boot_during_supervisor_outage"])
        suite.case("recover_host_services", "Metrics and bounded pressure resume on the same runtime and reservations", metrics_and_pressure, ["recover_same_boot"])
        if args.invalid_workdir:
            suite.case("invalid_workdir_recovery_refused", "A ready actual guest cannot bypass failed create-time directory validation", refuse_invalid_create, ["recover_same_boot"])
        else:
            suite.case("recover_restore_completion" if args.restore else "recover_create_completion",
                       "Same boot finishes host validation and admitted operation; full restores retain RAM and retire restore intent",
                       complete_create, ["recover_same_boot"])
        suite.case("terminal_retirement", "Stop proves exact process exit before releasing reservations/endpoints", stop_releases, ["recover_host_services"])
    finally:
        if runtime_stopped:
            try:
                signal_runtime(signal.SIGCONT)
            except (AssertionError, ProcessLookupError, FileNotFoundError):
                pass
        if launcher is not None and launcher.poll() is None:
            launcher.kill()
            launcher.wait(timeout=5)
        if service is None:
            try:
                start_supervisor()
            except Exception as error:
                suite.cases.append({"id": "cleanup_restart", "verdict": "FAIL", "detail": str(error)})
        if service is not None and service.poll() is None:
            suite.cleanup()
        if runtime_fd is not None:
            if not select.select([runtime_fd], [], [], 0)[0]:
                # Last-resort test teardown still targets the original process object only.
                try:
                    signal_runtime(signal.SIGKILL)
                except (AssertionError, ProcessLookupError, FileNotFoundError):
                    pass
            os.close(runtime_fd)
        if service is not None and service.poll() is None:
            service.terminate()
            try:
                service.wait(timeout=10)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait(timeout=5)
        service_log.close()
        launch_log.close()
        suite.save()
    if any(case["verdict"] != "PASS" for case in suite.cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

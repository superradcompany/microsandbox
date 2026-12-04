#!/usr/bin/env python3
"""Live VM qualification of bounded logs across actual supervisor SIGKILLs.

Only processes started by this harness are killed. Each run uses a new home;
guest/host coordination uses an explicitly granted scratch directory, so no
SDK call can accidentally autostart a supervisor during an outage.
"""

import argparse
import array
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import socket
import subprocess
import struct
import time


def wait_for(predicate, description, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("timed out: " + description)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ["binary", "baseline", "agent", "firmware", "output"]:
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--image", default="alpine:3.21")
    parser.add_argument("--receipt-test", type=Path, help="Compiled Rust runtime test executable for live fenced receipt qualification")
    args = parser.parse_args()
    for key in ["binary", "baseline", "agent", "firmware"]:
        setattr(args, key, getattr(args, key).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    if args.receipt_test:
        args.receipt_test = args.receipt_test.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("parity", Path(__file__).with_name("supervisor-parity.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite = module.Suite(args, "candidate-supervised", args.binary)
    coordination = suite.root / "coordination"
    coordination.mkdir()
    service = None
    service_log = (suite.output / "supervisor-process.log").open("ab")
    sandbox_name = "logs-outage"
    sandbox = suite.home / "sandboxes" / sandbox_name
    suite.names.add(sandbox_name)

    def start_supervisor():
        nonlocal service
        service = subprocess.Popen([str(args.binary), "supervisor", "serve"],
                                   env=suite.env, cwd=suite.root, stdin=subprocess.DEVNULL,
                                   stdout=service_log, stderr=service_log)
        def ready():
            assert service.poll() is None, "supervisor exited before readiness"
            return subprocess.run([str(args.binary), "supervisor", "status", "--json"],
                                  env=suite.env, cwd=suite.root, capture_output=True,
                                  timeout=5).returncode == 0
        wait_for(ready, "supervisor readiness")

    def crash_supervisor():
        nonlocal service
        assert service is not None and service.poll() is None
        service.kill()
        assert service.wait(timeout=10) != 0
        service = None

    def trigger(name):
        (coordination / name).touch()

    def has_log(marker, prefix="exec"):
        path = sandbox / "logs" / (prefix + ".log")
        return path.exists() and marker in path.read_text(errors="replace")

    def runtime_pid():
        with sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True) as db:
            row = db.execute("SELECT r.pid FROM run r JOIN sandbox s ON s.id=r.sandbox_id WHERE s.name=? AND r.status='Running' ORDER BY r.id DESC LIMIT 1", (sandbox_name,)).fetchone()
        assert row is not None, "runtime is not running"
        return row[0]

    workload = r'''
set -eu
(while :; do date +%s > /coord/heartbeat; sleep 1; done) &
printf 'before-outage\n'
touch /coord/ready
while ! test -e /coord/small; do sleep 0.1; done
printf 'within-capacity\n'
touch /coord/small-done
while ! test -e /coord/flood; do sleep 0.1; done
head -c 16777216 /dev/zero | tr '\000' x
printf '\noverflow-tail\n'
touch /coord/flood-done
while ! test -e /coord/recovered; do sleep 0.1; done
printf 'after-recovery\n'
touch /coord/recovered-done
while ! test -e /coord/final; do sleep 0.1; done
printf 'final-buffered-output\n'
touch /coord/final-done
while :; do sleep 1; done
'''

    try:
        suite.case("supervisor_start", "Start an explicitly owned supervisor process", start_supervisor)
        suite.case("boot", "Boot a real supervised VM with a long-lived primary workload", lambda: (
            suite.command("run", args.image, "--name", "logs-outage", "--supervised", "--require-running",
                          "--cpus", "1", "--memory", "256M", "--max-memory", "512M", "--no-net", "--detach",
                          "--mount-dir", f"{coordination}:/coord", "--", "sh", "-c", workload, timeout=180),
            wait_for(lambda: (coordination / "ready").exists(), "guest readiness"),
            wait_for(lambda: has_log("before-outage"), "initial log collection")), ["supervisor_start"])
        if "boot" not in suite.passed:
            raise AssertionError("cannot exercise outage behavior without a running VM")
        pid = runtime_pid()
        manifest = next((sandbox / "supervised-runs").glob("*/logs.recovery"))
        identity = json.loads(manifest.read_text())["identity"]
        bound = 8_400_960

        def recovery_tag(role, server, client=b""):
            body = (b"msb-log-recovery-v1\0" + role + bytes(identity["boot"])
                    + identity["device"].to_bytes(8, "little")
                    + identity["inode"].to_bytes(8, "little") + server + client)
            return hmac.digest(bytes(identity["key"]), body, hashlib.sha256)

        def recover_ring(tamper=False, marker=None):
            directory = os.open(manifest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            received = []
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
                    peer.settimeout(3)
                    peer.connect(f"/proc/self/fd/{directory}/logs.recovery.sock")
                    challenge = peer.recv(128)
                    assert len(challenge) == 64
                    server = challenge[:32]
                    assert hmac.compare_digest(challenge[32:], recovery_tag(b"server", server))
                    client = os.urandom(32)
                    proof = recovery_tag(b"client", server, client)
                    if tamper:
                        proof = bytes([proof[0] ^ 1]) + proof[1:]
                    peer.sendall(client + proof)
                    body, ancillary, flags, _ = peer.recvmsg(128, socket.CMSG_SPACE(64), socket.MSG_CMSG_CLOEXEC)
                    for level, kind, data in ancillary:
                        assert level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS
                        fds = array.array("i")
                        fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
                        received.extend(fds)
                    if tamper:
                        assert not body and not received, "unauthenticated client received a capability"
                        return
                    assert not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                    assert hmac.compare_digest(body, recovery_tag(b"handle", server, client))
                    assert len(received) == 1
                    fd = received[0]
                    stat = os.fstat(fd)
                    assert (stat.st_dev, stat.st_ino, stat.st_size) == (identity["device"], identity["inode"], bound)
                    assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                    required = fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
                    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required == required
                    assert not (manifest.parent / "logs.spool").exists(), "ordinary-file fallback used"
                    # This read is bounded by the independently validated kernel
                    # extent. It coordinates a crash after output reaches the
                    # ring, without asking the paused supervisor to collect it.
                    return marker is None or marker in os.pread(fd, bound, 0)
            finally:
                for fd in received:
                    os.close(fd)
                os.close(directory)

        suite.case("authenticated_handle", "Live runtime returns only its exact sealed read-only ring after mutual authentication", recover_ring, ["boot"])
        suite.case("wrong_authentication", "Live runtime refuses a forged recovery MAC without returning descriptors", lambda: recover_ring(True), ["authenticated_handle"])

        def receipts(scan_only=False):
            if not args.receipt_test:
                return
            with sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True) as db:
                lineage, endpoint = db.execute("SELECT hex(sandbox_lineage_id),agent_endpoint FROM supervisor_run WHERE runtime_boot_id=?", (bytes(identity["boot"]),)).fetchone()
            env = dict(suite.env, MSB_TEST_RECEIPT_DIRECTORY=str(manifest.parent),
                       MSB_TEST_RECEIPT_BOOT=bytes(identity["boot"]).hex(),
                       MSB_TEST_RECEIPT_LINEAGE=lineage,
                       MSB_TEST_RECEIPT_SOCKET=str(Path(endpoint).with_name("control.sock")))
            if scan_only:
                env["MSB_TEST_RECEIPT_SCAN_ONLY"] = "1"
            else:
                assert service is None, "receipt mutations must execute during actual supervisor outage"
            result = subprocess.run([str(args.receipt_test), "--exact",
                                     "runner::control::durable::tests::live_mapped_control_receipts",
                                     "--ignored", "--nocapture"], env=env, capture_output=True, text=True, timeout=30)
            assert result.returncode == 0 and "1 passed" in result.stdout, (result.stdout + result.stderr)[-4000:]

        if args.receipt_test:
            def receipt_outage():
                crash_supervisor()
                try:
                    receipts()
                finally:
                    start_supervisor()
                assert runtime_pid() == pid
            suite.case("control_receipts_outage", "Fenced control persists and replays exactly once while supervisor is dead", receipt_outage, ["boot"])

        def small_outage():
            crash_supervisor()
            trigger("small")
            wait_for(lambda: (coordination / "small-done").exists(), "small output during outage")
            assert runtime_pid() == pid
            start_supervisor()
            wait_for(lambda: has_log("within-capacity"), "small output replay")
            assert not has_log('"e":"log.gap"'), "unexpected gap within capacity"
        suite.case("short_outage", "SIGKILL supervisor; retain small output without gaps or VM restart", small_outage, ["boot"])

        def host_services_recovered():
            # FD88 is the admitted read-only pressure object, not a replacement created by the
            # new supervisor. A fresh publication proves authenticated auxiliary recovery ran.
            descriptor = Path(f"/proc/{pid}/fd/88")
            identity_before = (descriptor.stat().st_dev, descriptor.stat().st_ino)
            def pressure_fresh():
                with descriptor.open("rb") as stream:
                    magic, boot, maximum, sequence, timestamp, target = struct.unpack("<8s16sQQQQ", stream.read(56))
                assert magic == b"MSBPRS01" and maximum > 0 and 0 < target <= maximum
                return sequence % 2 == 0 and 0 <= time.monotonic_ns() - timestamp < 2_000_000_000
            wait_for(pressure_fresh, "recovered host pressure publication")
            first = json.loads(suite.command("metrics", sandbox_name, "--format", "json").stdout)
            def fresh_metrics():
                current = json.loads(suite.command("metrics", sandbox_name, "--format", "json").stdout)
                return current["timestamp"] != first["timestamp"] and current["state"] == "running"
            wait_for(fresh_metrics, "recovered host metrics aggregation")
            assert runtime_pid() == pid
            assert identity_before == (descriptor.stat().st_dev, descriptor.stat().st_ino)
        suite.case("host_services_recovered", "Replacement supervisor resumes exact pressure backing and live isolated-metrics aggregation", host_services_recovered, ["short_outage"])

        def overflow_outage():
            crash_supervisor()
            trigger("flood")
            wait_for(lambda: (coordination / "flood-done").exists(), "guest output exceeding ring capacity", timeout=120)
            heartbeat = (coordination / "heartbeat").read_text()
            wait_for(lambda: (coordination / "heartbeat").read_text() != heartbeat, "guest heartbeat during outage")
            assert runtime_pid() == pid, "runtime changed during supervisor outage"
            recover_ring()
            start_supervisor()
            wait_for(lambda: has_log("overflow-tail") and has_log('"e":"log.gap"'), "overflow replay and gap marker")
            for prefix in ["kernel", "runtime"]:
                wait_for(lambda prefix=prefix: has_log("microsandbox log gap:", prefix), prefix + " gap marker")
            entries = [json.loads(line) for line in (sandbox / "logs/exec.log").read_text().splitlines()]
            assert any(entry.get("e") == "log.gap" and entry["last"] >= entry["first"] for entry in entries)
        suite.case("overflow_outage", "Guest continues through SIGKILL and overflow; bounded spool and explicit valid gaps", overflow_outage, ["short_outage"])

        def after_recovery():
            trigger("recovered")
            wait_for(lambda: has_log("after-recovery"), "ongoing logs after recovery")
            assert runtime_pid() == pid
            suite.command("logs", "logs-outage", "--tail", "2", contains="after-recovery")
        suite.case("after_recovery", "New output reaches existing CLI logs API without VM restart", after_recovery, ["overflow_outage"])

        def runtime_only_death():
            assert service is not None and service.poll() is None
            # SIGSTOP retains the supervisor's descriptors but guarantees that
            # it cannot collect this output before the runtime dies.
            service.send_signal(signal.SIGSTOP)
            try:
                trigger("final")
                wait_for(lambda: (coordination / "final-done").exists(), "final output from guest")
                wait_for(lambda: recover_ring(marker=b"final-buffered-output"), "output committed to retained ring")
                assert runtime_pid() == pid
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
                assert sandbox_name.encode() in cmdline and b"machine" in cmdline
                os.kill(pid, signal.SIGKILL)
            finally:
                service.send_signal(signal.SIGCONT)
            wait_for(lambda: has_log("final-buffered-output"), "runtime-only crash output collection")
            assert not has_log('"reason":"ring_lost"'), "retained backing was incorrectly declared lost"
            wait_for(lambda: (manifest.parent / "logs.collected").exists(), "terminal ring retirement")
            receipts(scan_only=True)

        def terminal_observed():
            with sqlite3.connect(f"file:{suite.home / 'db/msb.db'}?mode=ro", uri=True) as db:
                row = db.execute("SELECT observed_lifecycle FROM sandbox_local_control WHERE sandbox_name=?", (sandbox_name,)).fetchone()
            return row is not None and row[0] in ("stopped", "failed")

        suite.case("runtime_only_death", "Kill runtime while collection is paused; surviving supervisor drains retained output", runtime_only_death, ["after_recovery"])

        def process_death():
            nonlocal pid, manifest, identity, sandbox, sandbox_name
            # A fresh run supplies a primary workload explicitly. `start` alone
            # does not repeat the transient `run --detach` launch intent.
            # Preserve the previous VM's crash evidence in its own directory.
            wait_for(terminal_observed, "supervisor terminal lifecycle observation")
            for filename in ["final", "final-done"]:
                (coordination / filename).unlink(missing_ok=True)
            sandbox_name = "logs-loss"
            sandbox = suite.home / "sandboxes" / sandbox_name
            suite.names.add(sandbox_name)
            suite.command("run", args.image, "--name", sandbox_name, "--supervised", "--require-running",
                          "--cpus", "1", "--memory", "256M", "--max-memory", "512M", "--no-net", "--detach",
                          "--mount-dir", f"{coordination}:/coord", "--", "sh", "-c", workload, timeout=180)
            pid = runtime_pid()
            manifest = next((sandbox / "supervised-runs").glob("*/logs.recovery"))
            identity = json.loads(manifest.read_text())["identity"]
            crash_supervisor()
            receipts()
            trigger("final")
            wait_for(lambda: (coordination / "final-done").exists(), "final output from guest")
            wait_for(lambda: recover_ring(marker=b"final-buffered-output"), "second boot output committed to ring")
            # Verify this is still the exact test-owned runtime before killing it.
            assert runtime_pid() == pid
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
            assert sandbox_name.encode() in cmdline and b"machine" in cmdline
            os.kill(pid, 9)
            # No runtime or supervisor is alive to supply an in-memory result.
            # The host must still validate the exact persisted receipt chain.
            receipts(scan_only=True)
            start_supervisor()
            wait_for(lambda: has_log('"reason":"ring_lost"'), "explicit loss after both ring holders die")
            entries = [json.loads(line) for line in (sandbox / "logs/exec.log").read_text().splitlines()]
            gaps = [entry for entry in entries if entry.get("reason") == "ring_lost"]
            assert gaps and all(entry["last"] is None for entry in gaps), "invented final sequence after total ring loss"
        if Path("/proc").exists():
            suite.case("runtime_death", "Both holders die: persisted logs survive and uncollected loss is explicit", process_death, ["runtime_only_death"])
    finally:
        if service is None:
            start_supervisor()
        suite.cleanup()
        if service.poll() is None:
            service.terminate()
            service.wait(timeout=10)
        service_log.close()
        suite.save()
    if any(case["verdict"] != "PASS" for case in suite.cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

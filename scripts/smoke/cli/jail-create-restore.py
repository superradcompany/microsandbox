"""Real local-guest qualification. Use a new, short MSB_HOME on an isolated Linux test host."""

import argparse
import hashlib
import json
import os
import pathlib
import resource
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--lane", choices=("released-direct", "direct", "denied", "jailed", "jailed-restore"), required=True)
    parser.add_argument("--image", default="alpine:3.21")
    parser.add_argument("--transfer-benchmark", action="store_true", help="Measure host CLI/SDK and VMM CPU and wall time for warm file transfers.")
    parser.add_argument("--prestart", action="store_true", help="Test an explicitly started supervisor; does not qualify SDK autostart.")
    args = parser.parse_args()
    home = pathlib.Path(os.environ["MSB_HOME"])
    if home.exists():
        raise SystemExit("refusing to reuse a catalog")
    home.mkdir(mode=0o700)
    catalog = home / "db" / "msb.db"
    denied = args.lane == "denied"
    jailed = args.lane in ("jailed", "jailed-restore")
    targets = ("original", "restored")

    def watch_cold_start(stop, observed):
        # Autostart opens this private log before spawning the supervisor. Status only
        # connects; it never starts a substitute supervisor for the operation being tested.
        while not (home / "run" / "supervisor.log").exists():
            if stop.wait(.01):
                return
        started = time.monotonic()
        while not stop.is_set() and time.monotonic() - started < 5:
            status = subprocess.run([args.binary, "supervisor", "status", "--json"], capture_output=True, timeout=5)
            if status.returncode == 0:
                observed.append(time.monotonic() - started)
                return
            stop.wait(.025)

    def cli(*args_, reject=False):
        cold = not args.prestart and "--isolation-profile" in args_ and not (home / "run" / "supervisor.log").exists()
        observed = []
        stop = threading.Event()
        monitor = threading.Thread(target=watch_cold_start, args=(stop, observed)) if cold else None
        if monitor:
            monitor.start()
        try:
            result = subprocess.run([args.binary, *args_], capture_output=True, text=True, timeout=240)
        finally:
            stop.set()
            if monitor:
                monitor.join()
        print(f"{args.lane} {args_[0]}: {result.returncode}", flush=True)
        if cold:
            assert observed and observed[0] <= 5, f"cold supervisor status not observed within 5s: {result.stderr[-400:]}"
            print(f"cold authenticated status after launcher log appeared: {observed[0]:.3f}s", flush=True)
        if reject:
            assert result.returncode != 0 and "unsupported_isolation_profile" in result.stderr, result.stderr
        elif result.returncode:
            raise RuntimeError(result.stderr[-2400:])
        return result.stdout

    def sql(statement, params=()):
        with sqlite3.connect(f"file:{catalog}?mode=ro", uri=True) as db:
            return db.execute(statement, params).fetchall()

    def admissions():
        return [sql("SELECT COUNT(*) FROM " + table)[0][0] for table in (
            "sandbox_local_control", "supervisor_operation", "supervisor_effect",
            "supervisor_replacement", "supervisor_resource_reservation", "run", "sandbox")]

    def refused(kind):
        return sql("""SELECT COUNT(*) FROM supervisor_request_replay WHERE request_kind=?
                      AND response_disposition='rejected' AND operation_id IS NULL""", (kind,))[0][0]

    def check_jailed_transport(name):
        digest = hashlib.sha256(name.encode()).hexdigest()[:24]
        endpoint = home / "run" / "sandboxes" / digest / "agent.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(10)
            peer.connect(str(endpoint))
            def take(n):
                buf = bytearray()
                while len(buf) < n:
                    part = peer.recv(n - len(buf))
                    assert part, "unexpected EOF in handshake"
                    buf.extend(part)
                return bytes(buf)
            take(8)  # Connection's permitted request-ID range.
            size, = struct.unpack(">I", take(4))
            assert 5 <= size <= 4 * 1024 * 1024
            assert b"local_transport" not in take(size), "jailed Ready advertised a local transport"
            # A non-negotiated upgrade closes only this client, with no reply/SCM_RIGHTS.
            peer.sendall(struct.pack(">IIB", 11, 0, 0) + b"MSBS\x01\x01")
            data, control, flags, _ = peer.recvmsg(8, socket.CMSG_SPACE(2 * 4))
            assert not data and not control and not flags & socket.MSG_CTRUNC
        print(f"{name}: unadvertised shared-memory upgrade disconnected without descriptors", flush=True)

    def transfer(name, size, repeats, scratch):
        pid, = sql("SELECT r.pid FROM run r JOIN sandbox s ON r.sandbox_id=s.id WHERE s.name=? AND r.status='Running'", (name,))[0]
        ticks = os.sysconf("SC_CLK_TCK")
        def cpu():
            fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            return children.ru_utime + children.ru_stime, (int(fields[11]) + int(fields[12])) / ticks
        source = scratch / f"sdk-source-{name}.bin"
        dest = scratch / f"sdk-readback-{name}.bin"
        source.write_bytes(os.urandom(size))
        expected = hashlib.sha256(source.read_bytes()).hexdigest()
        guest = name + ":/root/sdk-transfer.bin"
        for trial in range(repeats + 1):
            for direction, src, dst in (("upload", source, guest), ("download", guest, dest)):
                before = cpu()
                start = time.monotonic()
                cli("sandbox", "copy", "--quiet", str(src), str(dst))
                elapsed = time.monotonic() - start
                after = cpu()
                if direction == "download":
                    assert hashlib.sha256(dest.read_bytes()).hexdigest() == expected
                    dest.unlink()
                if trial:
                    print(json.dumps(dict(lane=args.lane, name=name, direction=direction,
                                          trial=trial, bytes=size, seconds=elapsed,
                                          sdk_cpu_s=after[0]-before[0], vmm_cpu_s=after[1]-before[1])), flush=True)
        assert cli("exec", name, "--no-stdin", "--", "sha256sum", "/root/sdk-transfer.bin").split()[0] == expected
        print(f"{name}: SDK upload, guest SHA-256 and SDK download agree ({size} bytes)", flush=True)
        return expected

    def evidence(name):
        if not jailed:
            return
        rows = sql("""SELECT r.pid, c.isolation_profile, length(sr.jail_plan_digest), sr.process_identity
                      FROM run r JOIN sandbox s ON r.sandbox_id=s.id JOIN supervisor_run sr ON sr.run_id=r.id
                      JOIN sandbox_local_control c ON c.sandbox_lineage_id=sr.sandbox_lineage_id
                      WHERE s.name=? AND sr.terminal_at IS NULL AND r.status='Running'""", (name,))
        assert len(rows) == 1 and rows[0][1:3] == ("linux-jail-v1", 32)
        blob = rows[0][3]
        assert blob.startswith(b"MSBHOST1")
        owner = json.loads(blob[8:])
        assert owner["process"]["pid"] == rows[0][0]
        broker = owner["broker"]
        assert broker["pid"] != rows[0][0] and broker["host_boot"] == owner["process"]["host_boot"]
        proc = pathlib.Path("/proc") / str(rows[0][0])
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        assert status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2", status
        assert int(status["Seccomp_filters"]) >= 2 and status["NSpid"].split()[-1] == "1", status
        assert int(status["CapEff"], 16) == 0
        _, _, path = (proc / "cgroup").read_text().strip().partition("0::/")
        assert path and ".." not in path.split("/")
        group = pathlib.Path("/sys/fs/cgroup") / path
        assert 0 < int((group / "memory.max").read_text()) and 0 < int((group / "pids.max").read_text())
        # A receipt alone could describe a dead helper or a recycled PID. Check the
        # running pair, including the broker's distinct PID-namespace contract.
        bp = pathlib.Path("/proc") / str(broker["pid"])
        assert int((bp / "stat").read_text().rsplit(")", 1)[1].split()[19]) == broker["start_ticks"]
        assert (bp / "cgroup").read_text() == (proc / "cgroup").read_text()
        bs = dict(line.split(":", 1) for line in (bp / "status").read_text().splitlines() if ":" in line)
        assert len(bs["NSpid"].split()) == len(pathlib.Path("/proc/self/status").read_text().split("NSpid:")[1].splitlines()[0].split())
        assert bs["NoNewPrivs"].strip() == "1" and int(bs["CapEff"], 16) == 0
        assert bs["Seccomp"].strip() == "2" and int(bs["Seccomp_filters"]) >= 2
        print(f"{name}: distinct live broker and PID-1 VMM, zero effective caps, stacked seccomp and finite shared cgroup limits", flush=True)

    def check_residency(name):
        # Distinguish a live sample from an absent or stale row. In particular, guest boot
        # alone doesn't prove that the next periodic residency scan survives confinement.
        until = time.monotonic() + 12
        while time.monotonic() < until:
            row = json.loads(cli("metrics", name, "--format", "json"))
            value = row.get("memory_host_resident_bytes")
            if row.get("state") == "running" and isinstance(value, int) and value > 0:
                print(f"{name}: guest RAM residency {value} bytes", flush=True)
                return
            time.sleep(.25)
        raise AssertionError(f"{name}: no positive running guest RAM sample")

    flags = ([] if args.lane == "released-direct" else ["--direct"]) if not jailed else ["--isolation-profile", "linux-jail-v1"]
    cleanup = []
    server = None
    scratch = tempfile.TemporaryDirectory(dir=home)
    source_digest = None
    size, repeats = (16 << 20, 3) if args.transfer_benchmark else (1 << 20, 0)
    try:
        if args.prestart:
            assert jailed or denied
            started = time.monotonic()
            with (home / "qualification-supervisor.log").open("wb") as log:
                server = subprocess.Popen([args.binary, "--warn", "supervisor", "serve"], stdout=log, stderr=log)
            while True:
                if server.poll() is not None or time.monotonic() - started > 90:
                    raise RuntimeError("explicit supervisor failed to become ready")
                if subprocess.run([args.binary, "supervisor", "status", "--json"], capture_output=True, timeout=5).returncode == 0:
                    break
                time.sleep(.1)
            print(f"explicit supervisor ready in {time.monotonic() - started:.2f}s", flush=True)
        # Use a real disk snapshot so a denied restore cannot pass due to an invalid input.
        # A direct seed lets restore be qualified independently of jailed create. It is
        # never a retry/fallback: the profile of each requested boot is fixed up front.
        seed_direct = args.lane == "jailed-restore"
        cli("create", args.image, "--name", targets[0], "--cpus", "1", "--memory", "256M", "--root-disk", "128M", *(["--direct"] if seed_direct else flags))
        cleanup.append(targets[0])
        if not seed_direct:
            evidence(targets[0])
        if jailed and not seed_direct:
            check_jailed_transport(targets[0])
        if not denied and args.lane != "released-direct":
            source_digest = transfer(targets[0], size, repeats, pathlib.Path(scratch.name))
        cli("exec", targets[0], "--no-stdin", "--", "sh", "-ec", "echo snapshot-marker >/root/jail-marker; sync")
        cli("snapshot", "create", "disk", "--group", "qa", "--sandbox", targets[0])
        if denied:
            cli("supervisor", "start")
            before = admissions()
            initial = {kind: refused(kind) for kind in ("sandbox.create", "snapshot.restore")}
            request = ["--isolation-profile", "linux-jail-v1"]
            cli("create", args.image, "--name", "denied-create", *request, reject=True)
            assert admissions() == before, "denied create mutated catalog or ran a VM"
            assert refused("sandbox.create") == initial["sandbox.create"] + 1
            cli("restore", "qa:disk", "--name", "denied-restore", *request, reject=True)
            assert admissions() == before, "denied restore mutated catalog or ran a VM"
            assert refused("snapshot.restore") == initial["snapshot.restore"] + 1
            print("create and restore: rejection receipts only; no admission, effect, reservation, or new VM", flush=True)
            return
        cli("restore", "qa:disk", "--name", targets[1], *flags)
        cleanup.append(targets[1])
        evidence(targets[1])
        if jailed:
            check_jailed_transport(targets[1])
        if args.lane != "released-direct":
            # Verify the source upload survived the snapshot before replacing it on the child.
            assert cli("exec", targets[1], "--no-stdin", "--", "sha256sum", "/root/sdk-transfer.bin").split()[0] == source_digest
            transfer(targets[1], size, repeats, pathlib.Path(scratch.name))
        assert cli("exec", targets[1], "--no-stdin", "--", "cat", "/root/jail-marker").strip() == "snapshot-marker"
        cli("exec", targets[1], "--no-stdin", "--", "sh", "-ec", "echo child >/root/jail-marker")
        assert cli("exec", targets[0], "--no-stdin", "--", "cat", "/root/jail-marker").strip() == "snapshot-marker"
        print("restored guest retained snapshot data and writes were independent", flush=True)
        if args.lane != "released-direct":
            for name in targets:
                check_residency(name)
    finally:
        scratch.cleanup()
        for name in reversed(cleanup):
            cli("stop", name, "--force")
            if args.lane != "released-direct":
                # Read SQLite directly: a later SDK lookup might reconcile and mask a missed write.
                assert sql("""SELECT s.status, r.status, r.terminated_at IS NOT NULL
                              FROM sandbox s JOIN run r ON r.sandbox_id=s.id
                              WHERE s.name=? ORDER BY r.id DESC LIMIT 1""", (name,)) == [
                    ("Stopped", "Terminated", 1)
                ], f"{name}: force-stop returned before catalog finalization"
        try:
            if (denied or jailed) and catalog.exists():
                cli("supervisor", "stop")
        finally:
            if server is not None:
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.terminate()
                    server.wait(timeout=5)


if __name__ == "__main__":
    main()

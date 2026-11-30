"""Compare the same guest assertions in direct and linux-jail-v1 catalogs. Run only on a provisioned KVM host."""

import argparse
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", choices=["direct", "jailed"], required=True)
    args = parser.parse_args()
    jailed = args.lane == "jailed"
    binary = os.environ["MSB_PATH"]
    home = pathlib.Path(os.environ["MSB_HOME"])
    home.mkdir(mode=0o700, exist_ok=False)
    archive = home / "source.tar"
    failures = []
    names = []

    def cli(*argv):
        r = subprocess.run([binary, *argv], capture_output=True, text=True, timeout=210)
        if r.returncode:
            raise RuntimeError(f"{argv[:2]} returned {r.returncode}: {r.stderr[-1600:]}")
        return r.stdout.strip()

    def guest(name, *cmd):
        return cli("exec", name, "--no-stdin", "--", *cmd)

    def check(label, fn):
        try:
            fn()
            print(f"{args.lane} {label}: PASS", flush=True)
            return True
        except Exception as e:
            failures.append(label)
            print(f"{args.lane} {label}: FAIL {e!s}", flush=True)
            return False

    disk_lane = jailed and bool(os.environ.get("MSB_QA_SECOND_DEVICE_DIR"))
    io_rates = {
        "disk_read_bytes_per_sec": (4 << 20, "host_default", "rbps"),
        "disk_read_iops": (64, "requested", "riops"),
    }

    def evidence(name, quota):
        info = json.loads(cli("inspect", name, "--format", "json"))
        assert info["status"].lower() == "running", info["status"]
        with sqlite3.connect(f"file:{home}/db/msb.db?mode=ro", uri=True) as db:
            pid, mode = db.execute(
                "SELECT r.pid,c.preferred_control_mode FROM run r "
                "JOIN sandbox s ON s.id=r.sandbox_id "
                "JOIN sandbox_local_control c ON c.sandbox_id=s.id "
                "WHERE s.name=? AND r.status='Running'",
                (name,),
            ).fetchone()
        assert mode == ("supervised" if jailed else "direct"), mode
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            sample = subprocess.run(
                [binary, "metrics", name, "--format", "json"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if sample.returncode and "no metrics recorded" in sample.stderr:
                time.sleep(0.25)
                continue
            assert sample.returncode == 0, sample.stderr
            metric = json.loads(sample.stdout)
            resident = metric.get("memory_host_resident_bytes") or metric.get("memory_bytes")
            if metric.get("state") == "running" and isinstance(resident, int) and resident > 0:
                print(f"{args.lane} {name}: guest RAM {resident} bytes", flush=True)
                break
            time.sleep(0.25)
        else:
            raise AssertionError(f"{name}: no positive live memory sample")
        if not jailed:
            return pid
        projection = info["isolation"]
        assert projection["profile"] == "linux-jail-v1" and projection["boot_id"], projection
        expected = {
            "cpu_quota_millicores": (quota, "requested"),
            "runtime_scratch_mib": (32, "requested"),
            "max_open_files": (4096, "requested"),
            "max_tasks": (256, "host_default"),
            "cpu_weight": (100, "host_default"),
        }
        if disk_lane:
            expected.update({key: (rate, origin) for key, (rate, origin, _) in io_rates.items()})
        for key, (value, origin) in expected.items():
            assert projection["applied"][key] == {"value": value, "origin": origin}, (key, projection)
        proc = pathlib.Path("/proc") / str(pid)
        status = dict(
            line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line
        )
        assert status["Seccomp"].strip() == "2" and int(status["Seccomp_filters"]) >= 2
        assert status["NoNewPrivs"].strip() == "1" and int(status["CapEff"], 16) == 0
        assert status["NSpid"].split()[-1] == "1"
        cg = pathlib.Path("/sys/fs/cgroup") / (proc / "cgroup").read_text().strip().split("0::/")[1]
        q, p = map(int, (cg / "cpu.max").read_text().split())
        assert q * 1000 == quota * p and int((cg / "cpu.weight").read_text()) == 100
        assert int((cg / "pids.max").read_text()) == 256
        limits = next(
            line
            for line in (proc / "limits").read_text().splitlines()
            if line.startswith("Max open files")
        )
        assert limits.split()[3:5] == ["4096", "4096"], limits
        if disk_lane:
            rows = (cg / "io.max").read_text().splitlines()
            assert len(rows) == 1, rows
            fields = dict(token.split("=") for token in rows[0].split()[1:])
            expected_rates = dict.fromkeys(("rbps", "wbps", "riops", "wiops"), "max")
            expected_rates.update({key: str(rate) for rate, _, key in io_rates.values()})
            assert fields == expected_rates, fields
            print(f"jailed {name}: io.max {rows[0]}", flush=True)
        return pid

    def flags(quota):
        if not jailed:
            return ["--direct"]
        result = [
            "--isolation-profile",
            "linux-jail-v1",
            "--jail-scratch",
            "32M",
            "--jail-cpu-quota-millicores",
            str(quota),
            "--jail-max-open-files",
            "4096",
        ]
        if disk_lane:
            result.extend(["--jail-disk-read-iops", "64"])
        return result

    def reject_over_ceiling():
        target = "over-ceiling"
        result = subprocess.run(
            [binary, "create", "alpine:3.21", "--name", target, *flags(2001)],
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert result.returncode != 0 and all(
            x in result.stderr for x in ("cpu_quota_millicores", "2001", "2000")
        ), result.stderr
        with sqlite3.connect(f"file:{home}/db/msb.db?mode=ro", uri=True) as db:
            for table, column in (
                ("sandbox", "name"),
                ("sandbox_local_control", "sandbox_name"),
                ("supervisor_operation", "sandbox_name"),
            ):
                assert not db.execute(
                    f"SELECT 1 FROM {table} WHERE {column}=?", (target,)
                ).fetchone(), table

    def negative_device():
        for name, path in [
            ("cross-device", os.environ["MSB_QA_SECOND_DEVICE_DIR"]),
            ("unknown-device", "/dev/shm"),
        ]:
            r = subprocess.run(
                [
                    binary,
                    "create",
                    "alpine:3.21",
                    "--name",
                    name,
                    "--isolation-profile",
                    "linux-jail-v1",
                    "--mount-dir",
                    f"{path}:/data",
                ],
                capture_output=True,
                text=True,
                timeout=45,
            )
            assert r.returncode and "one verified host block device" in r.stderr, r.stderr
            with sqlite3.connect(f"file:{home}/db/msb.db?mode=ro", uri=True) as db:
                for table, col in [
                    ("sandbox", "name"),
                    ("sandbox_local_control", "sandbox_name"),
                    ("supervisor_operation", "sandbox_name"),
                ]:
                    assert not db.execute(
                        f"SELECT 1 FROM {table} WHERE {col}=?", (name,)
                    ).fetchone(), table

    def read_io_workload():
        pid = evidence("parent", 500)
        cg = (
            pathlib.Path("/sys/fs/cgroup")
            / pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split("0::/")[1]
        )
        dev = (cg / "io.max").read_text().split()[0]

        def accounted():
            for row in (cg / "io.stat").read_text().splitlines():
                if row.split()[0] == dev:
                    return {k: int(v) for k, v in (s.split("=") for s in row.split()[1:])}
            return {}

        path = home.parent / "qa-read-volume" / "input"
        with path.open("wb") as out:
            for _ in range(32):
                out.write(b"r" * (1 << 20))
            out.flush()
            os.fsync(out.fileno())
            os.posix_fadvise(out.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        before = accounted()
        start = time.monotonic()
        guest("parent", "sh", "-ec", "dd if=/qa-read/input of=/dev/null bs=1M")
        read_elapsed = time.monotonic() - start
        after = accounted()
        read = after.get("rbytes", 0) - before.get("rbytes", 0)
        ops = after.get("rios", 0) - before.get("rios", 0)
        print(
            f"jailed cold sequential read: {read} host bytes, {ops} I/Os in {read_elapsed:.2f}s",
            flush=True,
        )
        assert read >= 24 << 20 and ops > 0, (read, ops)
        assert read_elapsed >= 5, f"32 MiB cold read took {read_elapsed}s at a 4 MiB/s cap"

        cold = path.with_name("random-input")
        with cold.open("wb") as out:
            for _ in range(64):
                out.write(b"i" * (1 << 20))
            out.flush()
            os.fsync(out.fileno())
            os.posix_fadvise(out.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        before = accounted()
        start = time.monotonic()
        guest(
            "parent",
            "sh",
            "-ec",
            "i=0; while [ $i -lt 256 ]; do dd if=/qa-read/random-input of=/dev/null bs=4096 skip=$(( (i*257)%16384 )) count=1 2>/dev/null; i=$((i+1)); done",
        )
        seconds = time.monotonic() - start
        after = accounted()
        count = after.get("rios", 0) - before.get("rios", 0)
        cold_bytes = after.get("rbytes", 0) - before.get("rbytes", 0)
        print(
            f"jailed cold scattered read: {count} I/Os, {cold_bytes} bytes in {seconds:.2f}s",
            flush=True,
        )
        assert count >= 192 and seconds >= (count / 64) * 0.7, (count, seconds)

    def create():
        extra = []
        if disk_lane:
            volume = home.parent / "qa-read-volume"
            volume.mkdir(mode=0o700)
            extra = ["--mount-dir", f"{volume}:/qa-read"]
        cli(
            "create",
            "alpine:3.21",
            "--name",
            "parent",
            "--cpus",
            "1",
            "--memory",
            "256M",
            "--root-disk",
            "128M",
            *flags(500),
            *extra,
        )
        names.append("parent")
        guest("parent", "sh", "-ec", "echo parent-data >/root/witness; sync")
        evidence("parent", 500)

    def restore():
        cli("snapshot", "create", "--sandbox", "parent", "--output", str(archive), "--plain-tar")
        bindings = ["-v", f"{home.parent / 'qa-read-volume'}:/qa-read"] if disk_lane else []
        cli("restore", str(archive), "--name", "restored", *flags(750), *bindings)
        names.append("restored")
        assert guest("restored", "cat", "/root/witness") == "parent-data"
        guest("restored", "sh", "-ec", "echo restored >/root/witness")
        assert guest("parent", "cat", "/root/witness") == "parent-data"
        evidence("restored", 750)

    def fork():
        cli("fork", "parent", "--name", "child", "--dangerously-inherit-resources")
        names.append("child")
        assert guest("child", "cat", "/root/witness") == "parent-data"
        guest("child", "sh", "-ec", "echo child >/root/witness")
        assert guest("parent", "cat", "/root/witness") == "parent-data"
        evidence("child", 500)

    def restart():
        before = evidence("parent", 500)
        cli("restart", "parent")
        after = evidence("parent", 500)
        assert before != after
        assert guest("parent", "cat", "/root/witness") == "parent-data"

    try:
        if check("create", create):
            if jailed:
                check("reject over-ceiling CPU before admission", reject_over_ceiling)
            if disk_lane:
                check("reject second or unverifiable device before admission", negative_device)
                check("throttle and account cold reads", read_io_workload)
            for name, fn in [("restore", restore), ("fork", fork), ("restart", restart)]:
                check(name, fn)
    finally:
        for name in reversed(names):
            check("cleanup " + name, lambda n=name: cli("stop", n, "--force"))
        if jailed and (home / "run/supervisor.log").exists():
            check("supervisor shutdown", lambda: cli("supervisor", "stop"))
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())

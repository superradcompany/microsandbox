#!/usr/bin/env python3
"""Qualify the reservation migration with an already-running historical direct VM.

Uses a fresh test home, preserves its evidence, and never resets an existing home. This is an
online-catalog compatibility check, not a jailed-VM test or the complete historical release matrix.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import tempfile
import time


def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


class Qualification:
    def __init__(self, args):
        self.args = args
        self.root = Path(tempfile.mkdtemp(prefix="msb-online-reservation-"))
        self.home = self.root / "home"
        self.config = self.root / "config.json"
        self.config.write_text("{}")
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("MSB_")}
        self.env.update(MSB_HOME=str(self.home), MSB_CONFIG_PATH=str(self.config),
                        MSB_BACKEND="local", MSB_SUPERVISOR_ENABLED="false",
                        MSB_AGENTD_PATH=str(args.agent), MSB_LIBKRUNFW_PATH=str(args.firmware),
                        NO_COLOR="1")
        self.record = {"home": str(self.home), "platform": platform.platform(),
                       "baseline_source": args.baseline_source,
                       "binaries": {str(path): digest(path) for path in (args.baseline, args.binary)},
                       "cases": [], "commands": []}
        self.current = "setup"
        self.save()

    def save(self):
        (self.args.output / "results.json").write_text(json.dumps(self.record, indent=2) + "\n")

    def command(self, *words, old_client=False, old_runtime=False, failure=False):
        binary = self.args.baseline if old_client else self.args.binary
        runtime = self.args.baseline if old_client or old_runtime else self.args.binary
        env = dict(self.env, MSB_PATH=str(runtime))
        invocation = [str(binary), *map(str, words)]
        started = time.monotonic()
        try:
            result = subprocess.run(invocation, env=env, cwd=self.root, input="", text=True,
                                    capture_output=True, timeout=180, check=False)
            entry = {"case": self.current, "argv": invocation, "runtime": str(runtime),
                     "exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        except subprocess.TimeoutExpired as error:
            self.record["commands"].append({"case": self.current, "argv": invocation,
                                            "runtime": str(runtime), "exit": "timeout",
                                            "stdout": str(error.stdout), "stderr": str(error.stderr)})
            self.save()
            raise
        entry["seconds"] = round(time.monotonic() - started, 3)
        self.record["commands"].append(entry)
        self.save()
        assert (result.returncode != 0 if failure else result.returncode == 0), entry
        return result

    def case(self, key, action):
        self.current = key
        try:
            action()
        except Exception as error:
            self.record["cases"].append({"id": key, "verdict": "FAIL", "detail": str(error)})
            self.save()
            raise
        self.record["cases"].append({"id": key, "verdict": "PASS"})
        self.save()
        print(key, "PASS", flush=True)

    def query(self, sql, parameters=()):
        # Read-only inspection never applies migrations or repairs test state behind the CLI.
        with sqlite3.connect(f"file:{self.home / 'db/msb.db'}?mode=ro", uri=True) as db:
            return db.execute(sql, parameters).fetchall()

    def run_record(self):
        rows = self.query("SELECT r.id, r.pid, r.status FROM run r JOIN sandbox s ON s.id=r.sandbox_id "
                          "WHERE s.name='online' ORDER BY r.id DESC LIMIT 1")
        assert len(rows) == 1, rows
        return rows[0]

    def assert_runtime(self, binary):
        run_id, pid, status = self.run_record()
        assert status == "Running" and pid > 0, (run_id, pid, status)
        assert digest(f"/proc/{pid}/exe") == self.record["binaries"][str(binary)], "wrong runtime binary"
        return run_id, pid, status

    def allocation_rows(self, run_id):
        result = {}
        for table in ("cpu_allocation", "writeback_allocation"):
            rows = self.query(f"SELECT id, run_id, lease_name FROM {table} WHERE run_id=? ORDER BY id", (run_id,))
            assert rows, f"{table} did not participate in this live test"
            result[table] = rows
        return result

    def guest(self, script, **options):
        return self.command("exec", "online", "--no-stdin", "--", "sh", "-ec", script, **options)

    def old_boot(self):
        self.command("create", self.args.image, "--name", "online", "--cpus", "1", "--memory", "256M",
                     "--root-disk", "128M", "--cpu-placement", "auto", "--no-net", old_client=True)
        self.old_run = self.assert_runtime(self.args.baseline)
        self.before = self.allocation_rows(self.old_run[0])
        assert not self.query("SELECT name FROM sqlite_master WHERE name='supervisor_resource_reservation'"), "baseline already has migration"
        self.guest("printf before-upgrade > /root/reservation-marker; sync", old_client=True)

    def migrate(self):
        self.command("list", "--format", "json")
        assert self.query("SELECT name FROM sqlite_master WHERE name='supervisor_resource_reservation'"), "migration absent"
        assert self.assert_runtime(self.args.baseline) == self.old_run, "upgrade replaced the old VM"
        assert self.allocation_rows(self.old_run[0]) == self.before, "upgrade changed live allocations"
        self.guest('test "$(cat /root/reservation-marker)" = before-upgrade; printf after-upgrade >> /root/reservation-marker; sync')

    def controls(self):
        self.command("pause", "online")
        self.command("resume", "online")
        # Use an online control operation. Changing environment intentionally requires restart
        # and would invalidate the assertion that this is still the original runtime process.
        self.command("modify", "online", "--root-disk", "192M")
        self.guest('test "$(cat /root/reservation-marker)" = before-upgradeafter-upgrade')
        assert self.assert_runtime(self.args.baseline) == self.old_run

    def stop_and_verify(self):
        run_id, _, _ = self.run_record()
        self.command("stop", "online", "--timeout", "20")
        self.command("wait", "online", "--timeout", "5s")
        deadline = time.monotonic() + 10
        while True:
            status = self.query("SELECT status, terminated_at FROM run WHERE id=?", (run_id,))
            remaining = sum(self.query(f"SELECT COUNT(*) FROM {table} WHERE run_id=?", (run_id,))[0][0]
                            for table in ("cpu_allocation", "writeback_allocation"))
            if status and status[0][0] == "Terminated" and status[0][1] and remaining == 0:
                return
            assert time.monotonic() < deadline, (status, remaining)
            time.sleep(0.1)

    def start_and_verify(self, old_runtime):
        self.command("start", "online", "--direct", old_runtime=old_runtime)
        self.assert_runtime(self.args.baseline if old_runtime else self.args.binary)
        self.guest('test "$(cat /root/reservation-marker)" = before-upgradeafter-upgrade')

    def old_reopen_refused(self):
        result = self.command("list", old_client=True, failure=True)
        assert ("newer or unrecognized database schema" in result.stderr
                and "unrecognized migration history" in result.stderr), result.stderr
        assert self.assert_runtime(self.args.baseline) == self.old_run

    def run(self):
        self.case("historical_vm_and_capacity_live", self.old_boot)
        self.case("online_migration_preserves_runtime_and_capacity", self.migrate)
        self.case("new_client_controls_historical_runtime", self.controls)
        self.case("old_client_reopen_cleanly_refused", self.old_reopen_refused)
        self.case("historical_runtime_exit_writes_and_releases_after_upgrade", self.stop_and_verify)
        self.case("new_client_launches_historical_runtime_after_upgrade", lambda: self.start_and_verify(True))
        self.case("relaunched_historical_runtime_stops_and_releases", self.stop_and_verify)
        self.case("candidate_runtime_reuses_same_home_and_guest_data", lambda: self.start_and_verify(False))
        self.case("candidate_runtime_stops_and_releases", self.stop_and_verify)
        self.case("remove_after_mixed_version_lifecycle", lambda: self.command("remove", "online"))
        self.case("removed_sandbox_not_discoverable", lambda: self.command("inspect", "online", failure=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "baseline", "agent", "firmware", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--baseline-source", required=True)
    parser.add_argument("--image", default="alpine:3.21")
    args = parser.parse_args()
    assert platform.system() == "Linux", "runtime executable identity uses Linux procfs"
    for key in ("binary", "baseline", "agent", "firmware"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    test = Qualification(args)
    try:
        test.run()
    finally:
        # Only this fresh home's one test sandbox is in scope. Preserve files and transcripts.
        test.current = "cleanup"
        try:
            test.command("stop", "online", "--force")
        except Exception as error:
            test.record["cleanup_note"] = str(error)
        test.save()


if __name__ == "__main__":
    main()

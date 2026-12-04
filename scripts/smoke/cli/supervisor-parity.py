#!/usr/bin/env python3
"""Compare observable CLI behavior using real VMs and isolated direct/supervised homes.

This is a bounded qualification slice, not a claim of complete API coverage. Every command,
assertion failure, prerequisite skip and cleanup result is retained in the output directory.
The historical baseline must be supplied explicitly; the candidate's direct mode is separate.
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


class Suite:
    def __init__(self, args, variant, binary):
        self.args, self.variant, self.binary = args, variant, binary
        tmp_base = "/private/tmp" if platform.system() == "Darwin" else None
        self.root = Path(tempfile.mkdtemp(prefix="msbp-", dir=tmp_base)).resolve()
        if os.name != "nt":
            os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.output = args.output / variant
        self.output.mkdir()
        self.config = self.root / "config.json"
        self.config.write_text("{}")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("MSB_")}
        self.env.update(MSB_HOME=str(self.home), MSB_CONFIG_PATH=str(self.config),
                        MSB_BACKEND="local", MSB_PATH=str(binary), MSB_AGENTD_PATH=str(args.agent),
                        MSB_LIBKRUNFW_PATH=str(args.firmware), NO_COLOR="1")
        if variant != "baseline-direct":
            self.env["MSB_SUPERVISOR_ENABLED"] = "true"
        self.mode = [] if variant == "baseline-direct" else [
            "--supervised" if variant == "candidate-supervised" else "--direct"]
        self.cases, self.commands, self.passed = [], [], set()
        self.names = set()
        self.current = "setup"
        self.save()

    def save(self):
        record = {"variant": self.variant, "binary": str(self.binary),
                  "binary_sha256": digest(self.binary) if not hasattr(self, "binary_digest") else self.binary_digest,
                  "home": str(self.home), "platform": platform.platform(),
                  "cases": self.cases, "commands": self.commands}
        self.binary_digest = record["binary_sha256"]
        (self.output / "results.json").write_text(json.dumps(record, indent=2) + "\n")

    def command(self, *words, expected=0, contains=None, timeout=90):
        invocation = [str(self.binary), *map(str, words)]
        start = time.monotonic()
        try:
            result = subprocess.run(invocation, env=self.env, cwd=self.root, input="",
                                    capture_output=True, text=True, timeout=timeout, check=False)
            entry = {"case": self.current, "argv": invocation, "exit": result.returncode,
                     "stdout": result.stdout, "stderr": result.stderr}
        except subprocess.TimeoutExpired as error:
            entry = {"case": self.current, "argv": invocation, "exit": "timeout",
                     "stdout": str(error.stdout or ""), "stderr": str(error.stderr or "")}
            self.commands.append(entry)
            self.save()
            raise AssertionError(f"command exceeded {timeout}s: {words}") from error
        entry["seconds"] = round(time.monotonic() - start, 3)
        self.commands.append(entry)
        self.save()
        if expected == "failure":
            assert result.returncode != 0, "expected refusal, command succeeded"
        else:
            assert result.returncode == expected, f"exit {result.returncode}: {result.stderr[-1800:]}"
        if contains is not None:
            assert contains in result.stdout, f"missing {contains!r} in stdout {result.stdout!r}"
        return result

    def case(self, key, description, action, requires=()):
        self.current = key
        missing = sorted(set(requires) - self.passed)
        row = {"id": key, "description": description}
        if missing:
            row.update(verdict="BLOCKED", detail="prerequisite did not pass: " + ", ".join(missing))
        else:
            start = time.monotonic()
            try:
                action()
                row.update(verdict="PASS", detail="observable assertions passed")
                self.passed.add(key)
            except Exception as error:
                row.update(verdict="FAIL", detail=f"{type(error).__name__}: {error}")
            row["seconds"] = round(time.monotonic() - start, 3)
        self.cases.append(row)
        self.save()
        print(self.variant, key, row["verdict"], row.get("detail", ""), flush=True)

    def create(self, name, *extra):
        self.names.add(name)
        return self.command("create", self.args.image, "--name", name, "--cpus", "1",
                            "--memory", "256M", "--max-memory", "512M", "--root-disk", "128M",
                            *self.mode, *extra, timeout=180)

    def guest(self, script, name="primary", expected=0, contains=None):
        return self.command("exec", name, "--no-stdin", "--", "sh", "-ec", script,
                            expected=expected, contains=contains)

    def ownership(self, name="primary"):
        databases = list(self.home.glob("db/msb.db")) + list(self.home.glob("msb.db"))
        assert databases, "no catalog found"
        with sqlite3.connect(f"file:{databases[0]}?mode=ro", uri=True) as db:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "sandbox_local_control" not in tables:
                assert self.variant == "baseline-direct", "candidate has no ownership table"
                return
            row = db.execute("SELECT preferred_control_mode FROM sandbox_local_control WHERE sandbox_name=?", (name,)).fetchone()
            actual = row[0] if row else "direct"
            expected = "supervised" if self.variant == "candidate-supervised" else "direct"
            assert actual == expected, f"expected {expected} ownership, found {actual}"

    def clone_state(self, name, operation):
        self.names.add(name)
        operation()
        self.guest('test "$(cat /root/parity-marker)" = parity-data; printf clone-ok', name, contains="clone-ok")
        self.ownership(name)
        if name == "full-restored":
            self.guest('test "$(cat /ram/full-restore-marker)" = memory-state', name)

    def run(self):
        case = self.case
        case("version", "Binary executes and reports its version", lambda: self.command("--version"))
        case("invalid_cpu", "Zero CPU input is rejected", lambda: self.command(
            "create", self.args.image, "--name", "invalid", "--cpus", "0", *self.mode, expected="failure"))
        case("volume_create", "Create a named directory volume", lambda: self.command("volume", "create", "data"))
        case("volume_list", "List the named volume", lambda: self.command("volume", "list", "--format", "json", contains="data"), ["volume_create"])
        case("volume_inspect", "Inspect the named volume", lambda: self.command("volume", "inspect", "data", contains="data"), ["volume_create"])
        case("create", "Boot real VM with resources, env, workdir, tmpfs and a named volume", lambda: self.create(
            "primary", "--no-net", "--env", "PARITY_VALUE=original", "--workdir", "/root", "--label", "parity=test",
            "--tmpfs", "/ram:16M", "--volume", "data:/data"), ["volume_create"])
        case("ownership", "Catalog records the requested control mode", self.ownership, ["create"])
        case("ping", "Guest agent responds after create completes", lambda: self.command("ping", "primary"), ["create"])
        case("exec_stdout", "Exec returns expected stdout", lambda: self.guest("printf parity-stdout", contains="parity-stdout"), ["create"])
        case("exec_exit", "Exec propagates guest exit status 17", lambda: self.guest("exit 17", expected=17), ["create"])
        def stderr():
            result = self.guest("printf parity-stderr >&2")
            assert "parity-stderr" in result.stderr
        case("exec_stderr", "Exec preserves stderr separately", stderr, ["create"])
        case("exec_stdin_eof", "No-stdin exec receives EOF", lambda: self.guest("cat; printf eof-ok", contains="eof-ok"), ["create"])
        def detached_job():
            # Attach defaults to live output, not historical replay. Delay output so the
            # separate listing and attachment clients can connect before it is emitted.
            result = self.command("exec", "primary", "--detach", "--no-stdin", "--", "sh", "-c", "sleep 5; printf job-marker; exit 0")
            self.job = result.stdout.strip()
            assert self.job, "missing job identity"
        case("job_detach", "Start a runtime-owned job and obtain its ID", detached_job, ["create"])
        case("job_list", "List retained detached job", lambda: self.command("jobs", "primary", "--all", "--format", "json", contains=self.job), ["job_detach"])
        case("job_attach", "Attach after creator CLI exits and receive live job output", lambda: self.command("attach", "primary", "--job", self.job, "--read-only", contains="job-marker"), ["job_detach"])
        case("job_wait", "Wait for detached job completion", lambda: self.command("wait", "primary", "--job", self.job, "--timeout", "5s"), ["job_detach"])
        case("exec_environment", "Create environment reaches guest execution", lambda: self.guest('test "$PARITY_VALUE" = original; printf env-ok', contains="env-ok"), ["create"])
        case("exec_workdir", "Create working directory reaches guest execution", lambda: self.guest('test "$PWD" = /root; printf cwd-ok', contains="cwd-ok"), ["create"])
        case("write_state", "Write disk, tmpfs and volume markers", lambda: self.guest(
            "printf parity-data > /root/parity-marker; printf ram-data > /ram/parity-marker; printf volume-data > /data/parity-marker; sync"), ["create"])
        case("duplicate_create", "Duplicate-name refusal leaves existing guest data intact", lambda: (
            self.command("create", self.args.image, "--name", "primary", *self.mode, expected="failure"),
            self.guest('test "$(cat /root/parity-marker)" = parity-data')), ["write_state"])
        case("inspect", "Inspect returns the sandbox record", lambda: self.command("inspect", "primary", contains="primary"), ["create"])
        case("list", "List contains the created sandbox", lambda: self.command("list", "--format", "json", contains="primary"), ["create"])
        case("status", "Status observes the running sandbox", lambda: self.command("status", "primary"), ["create"])
        case("touch", "Touch updates sandbox activity", lambda: self.command("touch", "primary"), ["create"])
        case("metrics", "Read metrics from a live sandbox", lambda: self.command("metrics", "primary", "--format", "json"), ["create"])
        case("logs", "Read bounded sandbox logs", lambda: self.command("logs", "primary", "--tail", "10"), ["create"])
        host_file = self.root / "host-copy.txt"
        host_file.write_text("host-copy-marker")
        case("copy_to_guest", "Host-to-guest copy preserves contents", lambda: (
            self.command("copy", host_file, "primary:/root/copied"),
            self.guest('test "$(cat /root/copied)" = host-copy-marker')), ["create"])
        copied = self.root / "returned.txt"
        def copy_back():
            self.command("copy", "primary:/root/copied", copied)
            assert copied.read_text() == "host-copy-marker"
        case("copy_from_guest", "Guest-to-host copy preserves contents", copy_back, ["copy_to_guest"])
        case("modify_environment", "Modify environment changes subsequent exec", lambda: (
            self.command("modify", "primary", "--env", "PARITY_VALUE=changed", "--restart"),
            self.guest('test "$PARITY_VALUE" = changed')), ["create"])
        case("modify_workdir", "Modify workdir changes subsequent exec", lambda: (
            self.command("modify", "primary", "--workdir", "/tmp", "--restart"),
            self.guest('test "$PWD" = /tmp')), ["create"])
        case("modify_labels", "Modify label is visible on inspect", lambda: (
            self.command("modify", "primary", "--label", "modified=yes"),
            self.command("inspect", "primary", contains="modified")), ["create"])
        case("pause", "Pause a resident VM", lambda: self.command("pause", "primary"), ["create"])
        case("resume", "Resume preserves guest disk state and agent usability", lambda: (
            self.command("resume", "primary"), self.guest('test "$(cat /root/parity-marker)" = parity-data')), ["pause", "write_state"])
        case("snapshot_disk", "Capture disk snapshot with integrity", lambda: self.command(
            "snapshot", "create", "parity", "--sandbox", "primary", "--name", "disk", "--integrity"), ["resume"])
        case("snapshot_full", "Capture full memory/execution snapshot with a tmpfs marker", lambda: (
            self.guest("printf memory-state > /ram/full-restore-marker"),
            self.command("snapshot", "checkpoint", "parity", "--sandbox", "primary", "--name", "full", "--full")), ["resume", "snapshot_disk"])
        case("snapshot_list", "List captured snapshots", lambda: self.command("snapshot", "list", "parity", "--format", "json", contains="disk"), ["snapshot_disk"])
        case("snapshot_inspect", "Inspect snapshot metadata", lambda: self.command("snapshot", "inspect", "parity", "--checkpoint", "disk"), ["snapshot_disk"])
        case("snapshot_verify", "Verify recorded snapshot integrity", lambda: self.command("snapshot", "verify", "parity", "--checkpoint", "disk"), ["snapshot_disk"])
        case("snapshot_head", "Read snapshot group head", lambda: self.command("snapshot", "head", "parity"), ["snapshot_disk"])
        archive = self.root / "export.msb"
        case("snapshot_export", "Export portable snapshot with image closure", lambda: self.command(
            "snapshot", "export", "parity", "--checkpoint", "disk", "--with-image", "-o", archive), ["snapshot_disk"])
        case("snapshot_import", "Import snapshot into a distinct group", lambda: self.command(
            "snapshot", "import", "imported", "--file", archive), ["snapshot_export"])
        case("snapshot_reindex", "Reindex snapshot catalog", lambda: self.command("snapshot", "reindex"), ["snapshot_disk"])
        case("snapshot_archive_capture", "Capture directly into an archive", lambda: self.command(
            "snapshot", "create", "--sandbox", "primary", "-o", self.root / "capture.msb"), ["resume"])
        for source, name, prerequisite in [("parity:disk", "disk-restored", "snapshot_disk"), ("parity:full", "full-restored", "snapshot_full")]:
            case("restore_" + name.split("-")[0], "Restore " + source + " and verify guest state/control mode",
                 lambda source=source, name=name: self.clone_state(name, lambda: self.command(
                     "restore", source, "--name", name, "--no-net", "--volume", "data:/data", *self.mode, timeout=180)), [prerequisite])
        case("fork", "Fork running VM and verify child state/control ownership", lambda: self.clone_state(
            "child", lambda: self.command("fork", "primary", "--name", "child", "--volume", "data:/data", "--dangerously-inherit-resources", timeout=180)), ["resume"])
        self.names.update(["child-a", "child-b"])
        case("fork_batch", "Fork batch returns two usable independent children", lambda: (
            # Only this isolated, no-network, no-credential fixture is inherited. This
            # exercises the explicit API option; no admission or security checks are disabled.
            self.command("fork", "primary", "--names", "child-a", "child-b", "--volume", "data:/data", "--dangerously-inherit-resources", timeout=180),
            self.guest('test "$(cat /root/parity-marker)" = parity-data', "child-a"),
            self.guest('test "$(cat /root/parity-marker)" = parity-data', "child-b"),
            self.ownership("child-a"), self.ownership("child-b")), ["resume"])
        case("compact_plan", "Plan owned-disk compaction", lambda: self.command("modify", "primary", "--compact", "--dry-run"), ["snapshot_disk"])
        case("disk_growth", "Grow root disk and retain guest data", lambda: (
            self.command("modify", "primary", "--root-disk", "192M"),
            self.guest('test "$(cat /root/parity-marker)" = parity-data')), ["write_state"])
        def restart_repeatedly():
            # A single success hid the previously observed stop/start race. Require ten
            # consecutive ready replacements and verify disk contents after each one.
            for _ in range(10):
                self.command("restart", "primary", timeout=180)
                self.guest('test "$(cat /root/parity-marker)" = parity-data')
        case("restart", "Ten consecutive restarts return ready guests with persistent disk data", restart_repeatedly, ["write_state"])
        case("stop", "Graceful stop reports success", lambda: self.command("stop", "primary", "--timeout", "20"), ["create"])
        case("wait_stopped", "Wait confirms terminal completion after stop returns", lambda: self.command(
            "wait", "primary", "--timeout", "2s", "--format", "json"), ["stop"])
        case("start", "Start stopped VM and preserve disk/volume contents", lambda: (
            self.command("start", "primary", *self.mode, timeout=180),
            self.guest('test "$(cat /root/parity-marker)" = parity-data; test "$(cat /data/parity-marker)" = volume-data')), ["wait_stopped", "write_state"])
        case("kill", "Force-stop reaches a terminal state", lambda: (
            self.command("stop", "primary", "--force"),
            self.command("wait", "primary", "--timeout", "2s")), ["start"])
        case("remove", "Remove stopped sandbox", lambda: self.command("remove", "primary"), ["kill"])
        case("missing_sandbox", "Removed sandbox is no longer discoverable", lambda: self.command("inspect", "primary", expected="failure"), ["remove"])
        case("image_list", "List materialized image cache", lambda: self.command("image", "list", "--format", "json", contains="alpine"), ["create"])
        case("image_inspect", "Inspect materialized image", lambda: self.command("image", "inspect", self.args.image), ["create"])
        case("storage_usage", "Read aggregate storage usage", lambda: self.command("df", "--format", "json"), ["create"])
        case("registry_list", "Read registry configuration without credentials", lambda: self.command("registry", "list"))
        self.names.update(["foreground", "background"])
        case("run_foreground", "Run a new named sandbox and return guest output", lambda: self.command(
            "run", self.args.image, "--name", "foreground", "--cpus", "1", "--memory", "256M", "--no-net", "--no-stdin", *self.mode,
            "--", "sh", "-c", "printf foreground-marker", contains="foreground-marker", timeout=180))
        case("run_background", "Detached create executes its workload after CLI exits", lambda: (
            self.command("run", self.args.image, "--name", "background", "--cpus", "1", "--memory", "256M", "--no-net", "--detach", *self.mode,
                         "--", "sh", "-c", "printf background-marker > /root/background-marker; sleep 120", timeout=180),
            self.guest("for i in 1 2 3 4 5; do test -f /root/background-marker && break; sleep 1; done; test \"$(cat /root/background-marker)\" = background-marker", "background")))
        self.cleanup()

    def cleanup(self):
        self.current = "cleanup"
        for name in sorted(self.names):
            try:
                # A failed create may have no row. Record both outcomes without deleting homes.
                self.command("stop", name, "--force", timeout=20)
            except Exception:
                pass
        if self.variant == "candidate-supervised":
            try:
                self.command("supervisor", "stop", timeout=20)
            except Exception as error:
                self.cases.append({"id": "cleanup_supervisor", "verdict": "FAIL", "detail": str(error)})
        self.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ["binary", "baseline", "agent", "firmware", "output"]:
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--image", default="alpine:3.21")
    parser.add_argument("--variant", choices=["all", "baseline-direct", "candidate-direct", "candidate-supervised"], default="all")
    args = parser.parse_args()
    for key in ["binary", "baseline", "agent", "firmware"]:
        setattr(args, key, getattr(args, key).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    variants = ["baseline-direct", "candidate-direct", "candidate-supervised"] if args.variant == "all" else [args.variant]
    for variant in variants:
        suite = Suite(args, variant, args.baseline if variant == "baseline-direct" else args.binary)
        try:
            suite.run()
        except BaseException:
            suite.cleanup()
            raise


if __name__ == "__main__":
    main()

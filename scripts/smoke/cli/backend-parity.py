#!/usr/bin/env python3
"""Cross-backend CLI parity smoke suite (`wasm` and `vm`).

Verifies the full local sandbox lifecycle and multi-runtime DX without ambient
`MSB_RUNTIME` / `MSB_VM_BACKEND` env vars:
  doctor -> create (--runtime) -> list/ps/inspect (RUNTIME) -> exec ->
  logs (stdout + system + kernel.log) -> metrics -> pause/resume ->
  stop/start (persisted backend) -> snap create/restore -> teardown.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


REPOSITORY = Path(__file__).resolve().parents[3]


def output_text(value):
    return value.decode(errors="replace") if isinstance(value, bytes) else value or ""


class ParitySmoke:
    def __init__(self, args):
        self.args = args
        self.binary = args.binary.expanduser().resolve(strict=True)
        if not self.binary.is_file() or not os.access(self.binary, os.X_OK):
            raise ValueError(f"msb binary is not executable: {self.binary}")

        if args.output:
            self.root = args.output.expanduser().resolve()
            self.root.mkdir(mode=0o700, parents=True, exist_ok=False)
            self.keep_root = True
        else:
            # macOS default temp dirs can exceed Unix socket path limits.
            self.root = Path(
                tempfile.mkdtemp(
                    prefix="msb-parity-",
                    dir="/tmp" if os.name == "posix" else None,
                )
            )
            self.keep_root = args.keep

        self.home = self.root / "home"
        self.logs = self.root / "logs"
        self.home.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)

        self.env = dict(os.environ)
        for key in (
            "MSB_HOME",
            "MSB_CONFIG_PATH",
            "MSB_BACKEND",
            "MSB_PROFILE",
            "MSB_RUNTIME",
            "MSB_VM_BACKEND",
        ):
            self.env.pop(key, None)

        self.env.update(
            MSB_HOME=str(self.home),
            MSB_BACKEND="local",
            MSB_PATH=str(self.binary),
            NO_COLOR="1",
        )
        # Share the local OCI image cache if present so offline/cached runs stay fast.
        default_cache = Path.home() / ".microsandbox" / "cache"
        if default_cache.is_dir() and not args.isolated_cache:
            target_cache = self.home / "cache"
            if not target_cache.exists():
                target_cache.symlink_to(default_cache)

        # Ensure `wasm` worker is discoverable in isolated MSB_HOME when testing wasm.
        if args.backend == "wasm" and not (
            self.env.get("MSB_WASM_BIN") or self.env.get("MSB_WASM_RUNNER")
        ):
            repo_runner = REPOSITORY / "scripts" / "smoke" / "unkernel" / "runner.mjs"
            if repo_runner.is_file():
                self.env["MSB_WASM_RUNNER"] = str(repo_runner)

        self.sandboxes = []
        self.step_count = 0

    def run(self, label, *arguments, allow_nonzero=False, timeout=None):
        limit = self.args.timeout if timeout is None else timeout
        cmd = [str(self.binary), *map(str, arguments)]
        started = time.monotonic()
        try:
            res = subprocess.run(
                cmd,
                env=self.env,
                cwd=self.root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=limit,
            )
            stdout, stderr, code = res.stdout, res.stderr, res.returncode
        except subprocess.TimeoutExpired as err:
            stdout, stderr = output_text(err.stdout), output_text(err.stderr)
            raise RuntimeError(
                f"{label} timed out after {limit}s\nstdout:\n{stdout[-1000:]}\nstderr:\n{stderr[-1000:]}"
            ) from err

        elapsed_ms = (time.monotonic() - started) * 1000.0
        self.step_count += 1
        prefix = f"{self.step_count:02d}-{label}"
        (self.logs / f"{prefix}.stdout.log").write_text(stdout, encoding="utf-8")
        (self.logs / f"{prefix}.stderr.log").write_text(stderr, encoding="utf-8")
        print(f"[parity:{self.args.backend}] {label}: {elapsed_ms:.0f} ms (exit={code})", flush=True)

        if not allow_nonzero and code != 0:
            raise RuntimeError(
                f"{label} failed (exit={code})\ncmd: {' '.join(cmd)}\nstdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-2000:]}"
            )
        return stdout.strip(), stderr.strip(), code

    def teardown(self):
        for name in reversed(self.sandboxes):
            self.run(f"cleanup-stop-{name}", "stop", name, allow_nonzero=True, timeout=20)
            self.run(f"cleanup-rm-{name}", "rm", name, allow_nonzero=True, timeout=20)
        if not self.keep_root:
            shutil.rmtree(self.root, ignore_errors=True)

    def execute(self):
        backend = self.args.backend
        src = "parity-src"
        dst = "parity-dst"
        snap = "parity-snap"

        # 1. Doctor reports both backends cleanly (exit 0 or 1 depending on host libkrunfw).
        doc_out, doc_err, _ = self.run("doctor", "doctor", allow_nonzero=True)
        combined_doc = f"{doc_out}\n{doc_err}"
        if "wasm runtime" not in combined_doc or "vm runtime" not in combined_doc:
            raise AssertionError(
                f"msb doctor output missing runtime diagnostics:\n{combined_doc}"
            )

        # 2. Launch with `msb run -d --runtime` (no MSB_RUNTIME env var!)
        #    with a primary workload so stdout, system, and kernel logs are all exercised.
        self.sandboxes.append(src)
        self.run(
            "run-detached",
            "run",
            "-d",
            "--runtime",
            backend,
            "--name",
            src,
            "--cpus",
            "2",
            "--max-cpus",
            "4",
            "--memory",
            "512M",
            "--max-memory",
            "1024M",
            self.args.image,
            "--",
            "sh",
            "-ec",
            "echo boot-stdout-parity && exec sleep 300",
        )

        # 3. Verify RUNTIME surfaces in list, ps, and inspect (both human and JSON).
        list_json_out, _, _ = self.run("list-json", "list", "--format", "json")
        list_entries = json.loads(list_json_out)
        src_list = next((e for e in list_entries if e.get("name") == src), None)
        if not src_list or src_list.get("runtime") != backend:
            raise AssertionError(f"msb list --format json expected runtime={backend}, got {src_list}")

        list_table_out, _, _ = self.run("list-table", "list")
        if "RUNTIME" not in list_table_out or backend not in list_table_out:
            raise AssertionError(f"msb list table missing RUNTIME/{backend}:\n{list_table_out}")

        ps_json_out, _, _ = self.run("ps-json", "ps", "--format", "json")
        ps_entries = json.loads(ps_json_out)
        src_ps = next((e for e in ps_entries if e.get("name") == src), None)
        if not src_ps or src_ps.get("runtime") != backend:
            raise AssertionError(f"msb ps --format json expected runtime={backend}, got {src_ps}")

        inspect_json_out, _, _ = self.run("inspect-json", "inspect", src, "--format", "json")
        inspect_obj = json.loads(inspect_json_out)
        if inspect_obj.get("runtime") != backend:
            raise AssertionError(
                f"msb inspect --format json expected runtime={backend}, got {inspect_obj.get('runtime')}"
            )

        # 4a. Live CPU/RAM resize + live online root disk grow (no restart on either vm or wasm).
        self.run("modify-live-cpu-ram", "modify", src, "--cpus", "3", "--memory", "768M")
        self.run("modify-grow-root", "modify", src, "--root-disk", "5G")
        grown_df, _, _ = self.run(
            "exec-verify-grown-root",
            "exec",
            src,
            "--",
            "sh",
            "-ec",
            "df -k / | awk 'NR==2 {print $2}'",
        )
        if int(grown_df.strip()) < 4_600_000:
            raise AssertionError(
                f"expected live grown root filesystem > 4.6 GB KiB, got {grown_df!r}"
            )

        # 4b. Exec + persistent disk write + in-RAM tmpfs write.
        exec_out, _, _ = self.run(
            "exec-write",
            "exec",
            src,
            "--",
            "sh",
            "-ec",
            "echo hello-parity > /marker.txt && echo ram-parity > /tmp/ram-parity.txt && cat /marker.txt",
        )
        if exec_out != "hello-parity":
            raise AssertionError(f"unexpected exec output: {exec_out!r}")

        # 5. Logs: kernel.log + `msb logs --source system` + `msb logs --source stdout`.
        kernel_log = self.home / "sandboxes" / src / "logs" / "kernel.log"
        if backend == "vm":
            # Quiet kernels may boot without a single diagnostic. Exercise
            # the actual console path and wait for the host writer to flush.
            self.run("console-marker", "exec", src, "--", "sh", "-ec", "echo parity-console > /dev/console")
            for _ in range(40):
                if kernel_log.is_file() and b"parity-console" in kernel_log.read_bytes():
                    break
                time.sleep(0.05)
            else:
                raise AssertionError(f"missing console marker in {kernel_log}")
        if not kernel_log.is_file():
            raise AssertionError(f"expected kernel.log at {kernel_log}")
        if backend == "wasm" and kernel_log.stat().st_size == 0:
            raise AssertionError(f"expected non-empty kernel.log for wasm at {kernel_log}")

        sys_logs, _, _ = self.run("logs-system", "logs", src, "--source", "system")
        if not sys_logs or "sandbox started" not in sys_logs:
            raise AssertionError(
                f"expected merged runtime+kernel output in `msb logs --source system`, got:\n{sys_logs}"
            )

        out_logs = ""
        for _ in range(10):
            out_logs, _, _ = self.run("logs-stdout", "logs", src, "--source", "stdout")
            if "boot-stdout-parity" in out_logs:
                break
            time.sleep(0.25)
        if "boot-stdout-parity" not in out_logs:
            raise AssertionError(
                f"expected primary workload stdout in `msb logs --source stdout`, got:\n{out_logs}"
            )

        # 6. Metrics: wait briefly for at least one periodic sample if needed, then verify.
        metrics_ok = False
        last_metrics = ""
        for _ in range(8):
            m_out, _, m_code = self.run(
                "metrics", "metrics", src, "--format", "json", allow_nonzero=True
            )
            last_metrics = m_out
            if m_code == 0 and m_out:
                parsed = json.loads(m_out)
                row = parsed[0] if isinstance(parsed, list) and parsed else parsed
                if isinstance(row, dict) and (
                    row.get("memory_bytes") is not None
                    or row.get("memory_limit_bytes") is not None
                    or row.get("state") == "running"
                ):
                    metrics_ok = True
                    break
            time.sleep(0.5)
        if not metrics_ok:
            raise AssertionError(f"expected live metrics telemetry, got:\n{last_metrics}")

        # 7. Pause & resume (Unix and Windows hosts).
        self.run("pause", "pause", src)
        self.run("resume", "resume", src)
        after_resume, _, _ = self.run("exec-after-resume", "exec", src, "--", "cat", "/marker.txt")
        if after_resume != "hello-parity":
            raise AssertionError(f"marker lost after pause/resume: {after_resume!r}")

        # 7b. Interactive/non-interactive SSH into running sandbox.
        ssh_out, _, _ = self.run("ssh", "ssh", src, "--", "echo", "ssh-parity-ok")
        if ssh_out != "ssh-parity-ok":
            raise AssertionError(f"unexpected ssh output: {ssh_out!r}")

        # 8. Stop & start WITHOUT MSB_RUNTIME env var (proves persisted runtime!).
        self.run("stop", "stop", src)
        self.run("start", "start", src)
        after_restart, _, _ = self.run("exec-after-start", "exec", src, "--", "cat", "/marker.txt")
        if after_restart != "hello-parity":
            raise AssertionError(f"marker lost after stop/start: {after_restart!r}")

        inspect_after_start = json.loads(
            self.run("inspect-after-start", "inspect", src, "--format", "json")[0]
        )
        if inspect_after_start.get("runtime") != backend:
            raise AssertionError(
                f"runtime changed after stop/start: {inspect_after_start.get('runtime')}"
            )

        # 9. Live disk-only snapshot (guest syncfs + rollover) & restore.
        self.run("exec-write-v2", "exec", src, "--", "sh", "-ec", "echo v2-parity > /marker2.txt")
        self.run("snap-create", "snap", "create", "--sandbox", src, snap)
        self.sandboxes.append(dst)
        self.run(
            "snap-restore",
            "snap",
            "restore",
            "--runtime",
            backend,
            "--name",
            dst,
            snap,
        )
        restored_out, _, _ = self.run(
            "exec-restored", "exec", dst, "--", "sh", "-ec", "cat /marker.txt && cat /marker2.txt"
        )
        if "hello-parity" not in restored_out or "v2-parity" not in restored_out:
            raise AssertionError(f"markers missing in restored sandbox: {restored_out!r}")

        inspect_dst = json.loads(
            self.run("inspect-dst", "inspect", dst, "--format", "json")[0]
        )
        if inspect_dst.get("runtime") != backend:
            raise AssertionError(
                f"restored sandbox expected runtime={backend}, got {inspect_dst.get('runtime')}"
            )

        # 10. Full snapshot (memory + disk) create, verify, and restore.
        full_snap = "parity-full-snap"
        full_dst = "parity-full-dst"
        self.run("exec-refresh-ram", "exec", src, "--", "sh", "-ec", "echo ram-parity > /tmp/ram-parity.txt")
        if backend == "wasm":
            # A reconnected bulk stream must start at the new relay's byte position.
            self.run("bulk-file", "exec", src, "--", "dd", "if=/dev/zero", "of=/tmp/bulk", "bs=1024", "count=1024")
            self.run("bulk-out", "cp", f"{src}:/tmp/bulk", self.root / "bulk")
            if (self.root / "bulk").stat().st_size != 1024 * 1024:
                raise AssertionError("incomplete bulk output before checkpoint")
        self.run(
            "snap-full-create",
            "snap",
            "create",
            "--full",
            "--integrity",
            "--sandbox",
            src,
            full_snap,
        )
        self.run("snap-full-verify", "snap", "verify", full_snap)
        self.sandboxes.append(full_dst)
        self.run(
            "snap-full-restore",
            "snap",
            "restore",
            "--runtime",
            backend,
            "--name",
            full_dst,
            full_snap,
        )
        full_out, _, _ = self.run(
            "exec-full-restored",
            "exec",
            full_dst,
            "--",
            "sh",
            "-ec",
            "cat /marker.txt && cat /marker2.txt && cat /tmp/ram-parity.txt",
        )
        if "hello-parity" not in full_out or "v2-parity" not in full_out or "ram-parity" not in full_out:
            raise AssertionError(f"full snapshot state mismatch: {full_out!r}")

        # 11. Live VM fork (disk + RAM + CoW isolation).
        fork_dst = "parity-fork"
        self.sandboxes.append(fork_dst)
        self.run("fork", "fork", "--name", fork_dst, src)
        fork_out, _, _ = self.run(
            "exec-fork",
            "exec",
            fork_dst,
            "--",
            "sh",
            "-ec",
            "cat /marker.txt && cat /marker2.txt && cat /tmp/ram-parity.txt",
        )
        if "hello-parity" not in fork_out or "v2-parity" not in fork_out or "ram-parity" not in fork_out:
            raise AssertionError(f"fork state mismatch: {fork_out!r}")

        if backend == "wasm":
            for child in (full_dst, fork_dst):
                name = f"{child}-again"
                self.run(name, "snap", "create", "--full", "--integrity", "--sandbox", child, name)
                self.run(f"verify-{name}", "snap", "verify", name)

        # 12. Restart after rollover/grow/fork verifies durable root-disk chain persistence.
        self.run("restart-after-rollover", "restart", src)
        post_restart, _, _ = self.run(
            "exec-after-rollover-restart",
            "exec",
            src,
            "--",
            "sh",
            "-ec",
            "cat /marker.txt && cat /marker2.txt",
        )
        if "hello-parity" not in post_restart or "v2-parity" not in post_restart:
            raise AssertionError(f"writes lost across restart after rollover: {post_restart!r}")

        print(f"PASS: cross-backend CLI parity smoke succeeded on '{backend}'!", flush=True)


def parse_args():
    parser = argparse.ArgumentParser(description="Cross-backend CLI parity smoke test")
    parser.add_argument(
        "--binary",
        type=Path,
        required=True,
        help="Path to the msb binary to test",
    )
    parser.add_argument(
        "--backend",
        choices=("wasm", "vm"),
        default="wasm",
        help="VM backend to verify (default: wasm)",
    )
    parser.add_argument(
        "--image",
        default="alpine",
        help="OCI image reference (default: alpine)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="Per-command timeout in seconds (default: 90)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Preserve smoke artifacts in this directory",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep the temporary smoke directory after completion",
    )
    parser.add_argument(
        "--isolated-cache",
        action="store_true",
        help="Do not reuse ~/.microsandbox/cache",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    smoke = ParitySmoke(args)
    try:
        smoke.execute()
    except Exception:
        smoke.keep_root = True
        print(f"Smoke logs preserved at: {smoke.root}", file=sys.stderr)
        raise
    finally:
        smoke.teardown()


if __name__ == "__main__":
    main()

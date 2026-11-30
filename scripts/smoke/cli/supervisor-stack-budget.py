#!/usr/bin/env python3
"""Linux x86_64 real-VM high-water gate for default-size Tokio supervisor workers."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "agent", "firmware", "report"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    binary, agent, firmware, report = (p.resolve() for p in (args.binary, args.agent, args.firmware, args.report))
    os.umask(0o077)
    results = {}
    # A real, short home avoids platform Unix socket length limits. Retain the
    # isolated home on failure for diagnosis; never clean an existing user home.
    root = Path(tempfile.mkdtemp(prefix="sb-", dir="/tmp"))
    print(f"Private stack-test home: {root}", flush=True)
    config = root / "config.json"
    config.write_text("{}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MSB_")}
    env.update(MSB_HOME=str(root / "h"), MSB_CONFIG_PATH=str(config), MSB_PATH=str(binary),
               MSB_AGENTD_PATH=str(agent), MSB_LIBKRUNFW_PATH=str(firmware), MSB_BACKEND="local",
               MSB_SUPERVISOR_ENABLED="true", NO_COLOR="1")
    if env.get("LD_PRELOAD"):
        raise RuntimeError("use a clean process environment for the stack probe")
    probe = root / "probe.so"
    subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                    Path(__file__).with_name("supervisor-stack-probe.c"), "-pthread", "-ldl", "-o", probe], check=True)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    left.settimeout(10)
    def cli(*words, check=True):
        return subprocess.run([binary, *words], env=env, timeout=150, capture_output=True, text=True, check=check)

    def guest(name, script):
        return cli("exec", name, "--no-stdin", "--", "sh", "-ec", script)

    def read_status(name):
        with sqlite3.connect(f"file:{root}/h/db/msb.db?mode=ro", uri=True) as db:
            row = db.execute("SELECT status FROM sandbox WHERE name=?", (name,)).fetchone()
        return row[0] if row else None

    def failed_child():
        # Pause capture on the same stable lock used by the SDK. Introduce a
        # creation error only after observing the child's durable Starting row.
        digest = hashlib.sha256(b"parent").hexdigest()[:32]
        lock = root / "h/run/locks" / (digest + ".snapshot-lineage.lock")
        with lock.open("a+b") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX)
            with subprocess.Popen([binary, "fork", "parent", "--name", "bad", "--dangerously-inherit-resources"],
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as cmd:
                try:
                    directory = root / "h/sandboxes/bad"
                    deadline = time.monotonic() + 30
                    while not (directory.is_dir() and read_status("bad") == "Starting"):
                        if cmd.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("failed child did not reach reservation")
                        time.sleep(.02)
                    with (directory / "runtime").open("x") as obstruction:
                        obstruction.write("isolated fixture: runtime directory unavailable")
                    fcntl.flock(guard, fcntl.LOCK_UN)
                    _, err = cmd.communicate(timeout=120)
                    print(f"Failed-child response: {err.rstrip()}", flush=True)
                    if cmd.returncode <= 0 or "bad" not in err:
                        raise RuntimeError(f"did not observe a child creation failure: {err}")
                finally:
                    fcntl.flock(guard, fcntl.LOCK_UN)
                    if cmd.poll() is None:
                        cmd.kill()
                        cmd.wait()
        status = read_status("bad")
        print(f"Failed-child catalog state before any explicit removal: {status!r}", flush=True)
        if status not in (None, "Stopped", "Crashed"):
            raise RuntimeError(f"cleanup left active child: {status}")
        if status is not None:
            cli("remove", "bad", "--force")
        if read_status("bad") is not None or directory.exists():
            raise RuntimeError("failed child's catalog row or staging directory survived cleanup")

    def measure(label, action):
        left.sendall(b"B")
        if left.recv(96).decode() != f"ready {server.pid}":
            raise RuntimeError("measurement is not attached to the original supervisor")
        completed = False
        try:
            action()
            completed = True
        finally:
            left.sendall(b"E")
            peak, observations = map(int, left.recv(96).split())
            results[label] = {"peak_touched_stack_bytes": peak, "worker_observations": observations,
                              "operation_checks_passed": completed}
            report.write_text(json.dumps(results, indent=2) + "\n")
            print(label, peak, "bytes", flush=True)
        if not observations or not peak:
            raise RuntimeError("no supervisor worker measurements")

    with (root / "supervisor.log").open("w") as log:
        server = subprocess.Popen([binary, "supervisor", "serve"], env=dict(env, LD_PRELOAD=str(probe),
                                  MSB_TEST_STACK_FD=str(right.fileno())), pass_fds=[right.fileno()],
                                  stdout=log, stderr=log)
        right.close()
        try:
            deadline = time.monotonic() + 30
            while cli("supervisor", "status", check=False).returncode:
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"supervisor failed to start; see {log.name}")
                time.sleep(.1)
            measure("create", lambda: cli("create", "alpine:3.21", "--supervised", "--require-running",
                    "--name", "parent", "--memory", "256M", "--cpus", "1", "--no-net", "--max-duration", "10m"))
            guest("parent", "echo inherited > /root/marker")
            for label, names in [("single_fork", ["child"]), ("batch_fork", ["left", "right"])]:
                measure(label, lambda: cli("fork", "parent", "--name" if len(names) == 1 else "--names",
                                          *names, "--dangerously-inherit-resources"))
                for name in names:
                    guest(name, 'test "$(cat /root/marker)" = inherited')
            measure("failed_child_cleanup", failed_child)
            guest("parent", 'test "$(cat /root/marker)" = inherited')
            if max(r["peak_touched_stack_bytes"] for r in results.values()) > 1792 * 1024:
                raise RuntimeError(f"worker stack budget exceeded (1792 KiB of 2048 KiB): {results}")
        finally:
            for name in ("bad", "child", "left", "right", "parent"):
                if server.poll() is None:
                    cli("remove", name, "--force", check=False)
            if server.poll() is None:
                cli("supervisor", "stop", check=False)
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            left.close()
    import shutil
    shutil.rmtree(root)


if __name__ == "__main__":
    main()

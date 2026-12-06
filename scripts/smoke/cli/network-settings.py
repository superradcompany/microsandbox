"""Verify restart/next-start network settings against a real VM.

Uses an isolated MSB_HOME and a Python Alpine guest. Checks listener behavior,
not just saved configuration. The supplied firmware must match the built CLI.
"""

import argparse
import json
import os
import socket
import subprocess
import time
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msb", required=True, help="Built CLI; codesign it on macOS")
    parser.add_argument("--firmware", required=True)
    parser.add_argument(
        "--out", required=True, help="New directory for isolated state and evidence"
    )
    args = parser.parse_args()
    home = Path(args.out).resolve()
    home.mkdir(parents=True, exist_ok=False)
    binary = str(Path(args.msb).resolve())
    (home / "config.json").write_text("{}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MSB_")}
    env.update(
        MSB_HOME=str(home),
        MSB_CONFIG_PATH=str(home / "config.json"),
        MSB_PATH=binary,
        MSB_LIBKRUNFW_PATH=str(Path(args.firmware).resolve()),
    )
    name = "settings-smoke"
    print("evidence", home, flush=True)

    def run(*args, check=True):
        p = subprocess.run(
            [binary, *args], env=env, text=True, capture_output=True, timeout=240, check=False
        )
        with (home / "commands.jsonl").open("a") as f:
            f.write(
                json.dumps(
                    {
                        "args": args,
                        "code": p.returncode,
                        "stdout": p.stdout,
                        "stderr": p.stderr,
                    }
                )
                + "\n"
            )
        if check and p.returncode:
            raise RuntimeError(str(args) + "\n" + p.stderr + "\n" + p.stdout)
        return p

    def inspect():
        return json.loads(run("inspect", name, "--format", "json").stdout)

    def patch(value, *flags, check=True):
        path = home / "update.json"
        path.write_text(json.dumps(value))
        return run("modify", name, "--net-conf", str(path), *flags, check=check)

    server = None
    try:
        run("create", "python:3.12-alpine", "--name", name)
        # A secret-only save materializes the default policy. Inspect must compare
        # effective policies, not report None -> Some(default) as a policy edit.
        env["SMOKE_PENDING_SECRET"] = "isolated-smoke-value"
        run("modify", name, "--secret", "SMOKE_PENDING_SECRET@example.com", "--next-start")
        pending = inspect()
        assert not any(row["field"] == "network.policy" for row in pending["pending_changes"]), pending["pending_changes"]
        run("modify", name, "--secret-rm", "SMOKE_PENDING_SECRET", "--next-start")
        # A real policy change must still be visible, with both activation paths.
        run("modify", name, "--net-default-egress", "allow", "--next-start")
        rows = [row for row in inspect()["pending_changes"] if row["field"] == "network.policy"]
        assert len(rows) == 1 and "live policy replacement" in rows[0]["effect"], rows
        run("modify", name, "--net-default-egress", "deny", "--next-start")
        before = inspect()
        run("exec", name, "--", "sh", "-c", "echo alive >/dev/shm/port-preflight")
        invalid = patch({"ports_add": [{"host_port": 0, "guest_port": 0}]}, "--restart", check=False)
        assert invalid.returncode != 0, "zero guest port must fail before restart"
        assert inspect()["config"] == before["config"]
        run("exec", name, "--", "cat", "/dev/shm/port-preflight")
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            preview = patch({"ports_add": [{"host_port": occupied.getsockname()[1], "guest_port": 8080}]}, "--restart", "--dry-run", "--format", "json")
            assert json.loads(preview.stdout)["conflicts"], "dry-run must report occupied nested ports"
            for policy in ("--next-start", "--restart"):
                invalid = patch({"ports_add": [{"host_port": occupied.getsockname()[1], "guest_port": 8080}]}, policy, check=False)
                assert invalid.returncode != 0, "occupied nested port must fail before mutation"
                assert inspect()["config"] == before["config"]
                run("exec", name, "--", "cat", "/dev/shm/port-preflight")
        preview = run("modify", name, "--port-rm", "65535", "--dry-run", "--format", "json")
        assert json.loads(preview.stdout)["conflicts"], "missing endpoint must produce a JSON plan"
        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            saved_port = candidate.getsockname()[1]
        patch({"ports_add": [{"host_port": saved_port, "guest_port": 8080}]}, "--restart")
        patch({"enabled": False}, "--restart")
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", saved_port))
            occupied.listen()
            disabled = inspect()
            invalid = patch({"ports_add": [{"host_port": 0, "guest_port": 9090}]}, "--restart", check=False)
            assert invalid.returncode != 0, "cannot add ports while networking is disabled"
            assert inspect()["config"] == disabled["config"]
            run("exec", name, "--", "sh", "-c", "echo alive >/dev/shm/port-preflight")
            preview = patch({"enabled": True}, "--restart", "--dry-run", "--format", "json")
            assert json.loads(preview.stdout)["conflicts"], "enable preview must check saved ports"
            assert patch({"enabled": True}, "--restart", check=False).returncode != 0
            assert inspect()["config"] == disabled["config"]
            run("exec", name, "--", "cat", "/dev/shm/port-preflight")
        patch({"enabled": True, "ports_replace": []}, "--restart")
        before = inspect()
        patch({"dns": {"query_timeout_ms": 7000}}, "--next-start")
        state = inspect()
        assert state["config"]["network"]["dns"]["query_timeout_ms"] == 7000
        assert state["active_config"]["network"] == before["active_config"]["network"]
        assert any(c["field"] == "network.dns" for c in state["pending_changes"])
        patch({"dns": {"query_timeout_ms": 7000}}, "--restart")
        state = inspect()
        assert state["active_config"]["network"]["dns"]["query_timeout_ms"] == 7000
        assert not any(c["field"] == "network.dns" for c in state["pending_changes"])
        assert patch({"tcp_accept_queue_size": 0}, "--restart", check=False).returncode != 0
        run("exec", name, "--", "true")
        assert inspect()["config"] == state["config"]
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        args = ["modify", name, "--port-add", f"{port}:8080"]
        run(*args)
        state = inspect()
        assert state["active_config"]["network"]["dns"]["query_timeout_ms"] == 7000
        server = subprocess.Popen(
            [
                binary,
                "exec",
                name,
                "--",
                "python",
                "-m",
                "http.server",
                "8080",
                "--bind",
                "0.0.0.0",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}", timeout=1) as response:
                    assert response.status == 200
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise AssertionError("published port never became reachable")
        run("modify", name, "--port-rm", f"{port}:8080", "--next-start")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}", timeout=2) as response:
            assert response.status == 200
        run("stop", name)
        run("start", name)
        assert inspect()["active_config"]["network"]["ports"] == []
        with socket.socket() as s:
            s.settimeout(1)
            assert s.connect_ex(("127.0.0.1", port)) != 0
        previous_policy = inspect()["config"]["network"].get("policy")
        patch({"enabled": False}, "--net-rule-add", "allow@api.example.com:tcp:443", "--restart")
        state = inspect()
        assert state["active_config"]["network"]["enabled"] is False
        saved_policy = state["config"]["network"]["policy"]
        assert saved_policy != previous_policy
        assert state["active_config"]["network"]["policy"] == saved_policy
        run("exec", name, "--", "true")
        patch({"enabled": True}, "--restart")
        state = inspect()
        assert state["active_config"]["network"]["enabled"] is True
        assert state["active_config"]["network"]["policy"] == saved_policy
        run("exec", name, "--", "true")
        # The real CLI loads policy and settings from YAML before applying flags.
        policy_file = home / "policy-update.yml"
        policy_file.write_text(
            "default_egress: allow\n"
            "dns: {query_timeout_ms: 7000}\n"
            "rules_replace:\n"
            "  - direction: egress\n"
            "    action: allow\n"
            "    destination: {domain: api.example.com}\n"
            "    protocols: [tcp]\n"
            "    ports: [{start: 443, end: 443}]\n"
        )
        run("modify", name, "--net-conf", str(policy_file), "--next-start")
        file_policy = inspect()["config"]["network"]["policy"]
        assert file_policy["default_egress"] == "allow"
        assert [r["destination"] for r in file_policy["rules"]] == [{"domain": "api.example.com"}]
        patch({"dns": {"query_timeout_ms": 6500}}, "--next-start")

        run(
            "modify",
            name,
            "--net-conf",
            str(policy_file),
            "--next-start",
            "--net-default-egress",
            "deny",
            "--net-rules",
            "allow@registry.npmjs.org:tcp:443",
        )
        state = inspect()
        policy = state["config"]["network"]["policy"]
        assert policy["default_egress"] == "deny"
        assert policy["default_ingress"] == "allow"
        assert [r["destination"] for r in policy["rules"]] == [{"domain": "registry.npmjs.org"}]
        assert state["config"]["network"]["dns"]["query_timeout_ms"] == 7000
        assert state["active_config"]["network"]["policy"] == saved_policy

        run("modify", name, "--net-conf", str(policy_file), "--net-rules", "", "--next-start")
        policy = inspect()["config"]["network"]["policy"]
        assert policy["rules"] == []
        assert policy["default_egress"] == "allow"

        run("modify", name, "--net-conf", str(policy_file), "--net-default", "deny", "--next-start")
        policy = inspect()["config"]["network"]["policy"]
        assert policy["default_egress"] == "deny"
        assert policy["default_ingress"] == "deny"

        def rule(domain):
            return {"direction": "egress", "action": "allow", "destination": {"domain": domain}}

        patch(
            {
                "rules_replace": [
                    rule("remove-file.example"),
                    rule("remove-flag.example"),
                    rule("keep.example"),
                ]
            },
            "--next-start",
        )
        patch(
            {
                "rules_remove": [rule("remove-file.example")],
                "rules_prepend": [rule("file-first.example")],
                "rules_add": [rule("file-last.example")],
            },
            "--net-rule-rm",
            "allow@remove-flag.example",
            "--net-rule-prepend",
            "allow@flag-first.example",
            "--net-rule-add",
            "allow@flag-last.example",
            "--next-start",
        )
        state = inspect()
        assert [
            r["destination"]["domain"] for r in state["config"]["network"]["policy"]["rules"]
        ] == [
            "file-first.example",
            "flag-first.example",
            "keep.example",
            "file-last.example",
            "flag-last.example",
        ]

        # Precedence does not silently discard incompatible operations from a file.
        for value, flags in [
            ({"rules_replace": []}, ["--net-rule-add", "allow@conflict.example"]),
            ({"replace": {"rules": []}}, ["--net-default-egress", "allow"]),
        ]:
            assert patch(value, *flags, "--next-start", check=False).returncode != 0
            assert inspect()["config"] == state["config"]
        print(
            "PASS next-start, invalid-preflight, live port add, deferred removal, "
            "disable/re-enable, policy-file precedence",
            flush=True,
        )
    finally:
        run("remove", name, "--force", check=False)
        if server is not None:
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.terminate()


if __name__ == "__main__":
    main()

# /// script
# requires-python = ">=3.10"
# dependencies = ["cbor2"]
# ///
"""Exercise live network policy through the CLI and a real VM.

Run with uv run. Requires virtualization and a matching firmware library. Uses its own MSB_HOME,
a loopback HTTP server, the Python Alpine image, and a built Python SDK. Evidence remains in --out.
"""

import argparse
import hashlib
import http.server
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

import cbor2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msb", required=True)
    parser.add_argument("--firmware", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    home = Path(tempfile.mkdtemp(prefix="msb-policy-", dir="/tmp")).resolve()
    (out / "home.txt").write_text(str(home))
    (home / "config.json").write_text("{}")
    binary = str(Path(args.msb).resolve())
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("MSB_")
    }
    env.update(
        MSB_HOME=str(home),
        MSB_PATH=binary,
        MSB_CONFIG_PATH=str(home / "config.json"),
        MSB_LIBKRUNFW_PATH=str(Path(args.firmware).resolve()),
    )
    admitted = threading.Event()
    peers = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path in ("/first", "/second"):
                peers.append(self.client_address)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            self.wfile.flush()
            if self.path == "/first":
                admitted.set()

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    name = "live-policy"

    def run(*command, check=True):
        result = subprocess.run(
            [binary, *command],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            text=True,
            timeout=240,
        )
        with (out / "commands.jsonl").open("a") as log:
            log.write(
                json.dumps(
                    {
                        "command": command,
                        "code": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr,
                    }
                )
                + "\n"
            )
        if check and result.returncode:
            raise AssertionError(f"{command}: {result.stderr}\n{result.stdout}")
        return result

    def control(target, operation, payload):
        digest = hashlib.sha256(target.encode()).hexdigest()[:24]
        endpoint = home / "run" / "sandboxes" / digest / "control.sock"
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(15)
            stream.connect(str(endpoint))

            def read_exact(length):
                data = b""
                while len(data) < length:
                    chunk = stream.recv(length - len(data))
                    assert chunk, "control endpoint closed before replying"
                    data += chunk
                return data

            def exchange(generation, request_id, message, value):
                body = cbor2.dumps(
                    {"v": generation, "t": message, "p": cbor2.dumps(value)}
                )
                stream.sendall(struct.pack(">IIB", len(body) + 5, request_id, 0) + body)
                size = struct.unpack(">I", read_exact(4))[0]
                assert 5 <= size <= 4 * 1024 * 1024
                response = read_exact(size)
                reply_id, flags = struct.unpack(">IB", response[:5])
                assert reply_id == request_id and flags == 1
                envelope = cbor2.loads(response[5:])
                return envelope["t"], cbor2.loads(envelope["p"])

            message, welcome = exchange(
                1,
                0,
                "control.hello",
                {
                    "protocol": "msb.control",
                    "min_generation": 3,
                    "max_generation": 3,
                    "max_frame_size": 4 * 1024 * 1024,
                    "max_in_flight": 1,
                },
            )
            assert message == "control.welcome" and welcome["generation"] == 3
            result = exchange(3, 1, operation, payload)
            with (out / "control.jsonl").open("a") as log:
                log.write(
                    json.dumps(
                        {"sandbox": target, "operation": operation, "result": result}
                    )
                    + "\n"
                )
            return result

    probe = f"import http.client; c=http.client.HTTPConnection('host.microsandbox.internal',{port},timeout=3); c.request('GET','/probe'); assert c.getresponse().read()==b'ok'"

    def allowed():
        run("exec", name, "--", "python", "-c", probe)

    def denied():
        result = run("exec", name, "--", "python", "-c", probe, check=False)
        assert result.returncode != 0, "a new connection bypassed the deny policy"
        # Check execution remains healthy; an unavailable sandbox is not proof of a deny.
        run("exec", name, "--", "python", "-c", "print('alive')")

    persistent = None
    try:
        run("create", "python:3.12-alpine", "--name", name)
        before = json.loads(run("inspect", name, "--format", "json").stdout)
        run(
            "modify",
            name,
            "--label",
            "smoke=policy",
            "--net-rule-rm",
            "deny@absent.example",
            "--next-start",
        )
        after = json.loads(run("inspect", name, "--format", "json").stdout)
        assert after["config"]["network"] == before["config"]["network"], (
            "no-op rule edit rewrote saved network config"
        )
        assert not any(
            change["field"] == "network.policy" for change in after["pending_changes"]
        ), "no-op rule edit created a phantom pending policy"
        digest = hashlib.sha256(name.encode()).hexdigest()[:24]
        endpoint = home / "run" / "sandboxes" / digest / "control.sock"
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(15)
            stream.connect(str(endpoint))
            stream.sendall(b'{"op":"capabilities"}\n')
            with stream.makefile("rb") as reply:
                capabilities = json.loads(reply.readline())
            assert capabilities["ok"]
            assert capabilities["capabilities"]["network_modify"]

        run("modify", name, "--net-rules", "allow@host")
        recorded = json.loads(run("inspect", name, "--format", "json").stdout)
        update = {"policy": recorded["config"]["network"]["policy"]}
        message, accepted = control(name, "control.network.modify", {"modification": {"replace": update["policy"]}})
        assert message == "control.network.modify.result"
        assert accepted["policy"] == update["policy"]
        allowed()
        # Invalid rule combinations must be rejected by the runtime before mutation.
        for direction, protocols, ports in [
            ("ingress", ["icmpv4"], []),
            ("egress", ["tcp"], [{"start": 443, "end": 80}]),
        ]:
            invalid = {
                "policy": {
                    "default_egress": "deny",
                    "default_ingress": "deny",
                    "rules": [{
                        "direction": direction,
                        "destination": "any",
                        "protocols": protocols,
                        "ports": ports,
                        "action": "allow",
                    }],
                },
            }
            message, rejected = control(name, "control.network.modify", {"modification": {"replace": invalid["policy"]}})
            assert message == "control.error"
            assert rejected["code"] == "policy_update_rejected"
            allowed()

        # Oversized normalized replies are refused before changing policy.
        oversized = {
            "policy": {
                "default_egress": "deny",
                "default_ingress": "allow",
                "rules": [
                    {
                        "direction": "egress",
                        "destination": {"domain": "api.example.com"},
                        "protocols": ["tcp"],
                        "ports": [],
                        "action": "allow",
                    }
                ]
                * 15000,
            },
        }
        message, rejected = control(name, "control.network.modify", {"modification": {"replace": oversized["policy"]}})
        assert message == "control.error" and rejected["code"] == "network_too_large"
        allowed()

        # Incremental edits use recorded config even after an out-of-band runtime update.
        drift = {
            "policy": {
                "default_egress": "deny",
                "default_ingress": "deny",
                "rules": [],
            },
        }
        message, _ = control(name, "control.network.modify", {"modification": {"replace": drift["policy"]}})
        assert message == "control.network.modify.result"
        denied()
        run("modify", name, "--net-rule-add", "allow@api.example.com")
        allowed()
        message, _ = control(name, "control.network.modify", {"modification": {"replace": drift["policy"]}})
        assert message == "control.network.modify.result"
        denied()
        run("modify", name, "--net-rules", "allow@host")
        allowed()
        run(
            "modify",
            name,
            "--net-rules",
            "allow@host:tcp:53,allow@host:udp:53,allow@public",
        )
        denied()

        run("pause", name)
        message, rejected = control(name, "control.network.modify", {"modification": {"replace": update["policy"]}})
        assert message == "control.error" and rejected["code"] == "runtime_busy"
        run("resume", name)
        denied()

        # Boot a VM without a NIC and probe its actual control endpoint.
        run("create", "python:3.12-alpine", "--name", "policy-disabled")
        run("modify", "policy-disabled", "--net-enabled=false", "--restart")
        disabled = json.loads(run("inspect", "policy-disabled", "--format", "json").stdout)
        assert disabled["active_config"]["network"]["enabled"] is False
        message, rejected = control("policy-disabled", "control.network.modify", {"modification": {"replace": update["policy"]}})
        assert message == "control.error" and rejected["code"] == "unsupported_feature"
        run("stop", "policy-disabled")
        run("rm", "policy-disabled", "--force")

        denied()
        run("modify", name, "--net-rule-add", "allow@host", "--format", "json")
        allowed()
        code = f"""import http.client, os, time
c = http.client.HTTPConnection('host.microsandbox.internal', {port}, timeout=10)
c.request('GET', '/first')
assert c.getresponse().read() == b'ok'
deadline = time.monotonic() + 60
while not os.path.exists('/tmp/continue-policy-test'):
    assert time.monotonic() < deadline, 'timed out waiting for policy update'
    time.sleep(.05)
# Read the original socket: HTTPConnection could reconnect and hide revocation.
try:
    closed = c.sock.recv(1) == b''
except (ConnectionResetError, BrokenPipeError):
    closed = True
assert closed, 'denied connection stayed open'
print('denied connection closed')
"""
        persistent = subprocess.Popen(
            [binary, "exec", name, "--", "python", "-u", "-c", code],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert admitted.wait(30), "the original connection was never admitted"
        run("modify", name, "--net-rule-rm", "allow@host", "--format", "json")
        denied()
        run("exec", name, "--", "touch", "/tmp/continue-policy-test")
        stdout, stderr = persistent.communicate(timeout=30)
        assert persistent.returncode == 0, (stdout, stderr)
        assert len(peers) == 1, "denied connection sent another request"
        (out / "revocation.txt").write_text(stdout + stderr)

        run("modify", name, "--net-rule-add", "allow@host")
        run("stop", name)
        run("start", name)
        allowed()
        run("modify", name, "--net-rule-rm", "allow@host", "--next-start")
        allowed()
        conflict = run("modify", name, "--net-rule-add", "allow@public", check=False)
        assert conflict.returncode != 0, (
            "incremental edit ignored pending next-start policy"
        )
        run("stop", name)
        run("start", name)
        denied()
        run("modify", name, "--net-default-ingress", "deny")
        run("modify", name, "--net-rules", "allow@host")
        allowed()
        replacement = json.loads(run("inspect", name, "--format", "json").stdout)
        assert (
            replacement["config"]["network"]["policy"]["default_ingress"] == "deny"
        ), "rule replacement changed the existing ingress default"
        # Repeating the same rule replacement leaves the effective policy unchanged.
        run("modify", name, "--net-rules", "allow@host")
        allowed()
        run("modify", name, "--net-rules", "", "--net-default-ingress", "deny")
        denied()
        cleared = json.loads(run("inspect", name, "--format", "json").stdout)
        assert cleared["config"]["network"]["policy"] == {
            "default_egress": "deny",
            "default_ingress": "deny",
            "rules": [],
        }
        (out / "result.json").write_text(
            json.dumps({"passed": True, "revoked_peer": peers[0]})
        )
        print(
            f"PASS: live rules, TCP revocation, restart/next-start, lifecycle gates, disabled network; evidence: {out}"
        )
    finally:
        if persistent is not None and persistent.poll() is None:
            persistent.terminate()
            persistent.communicate(timeout=15)
        run("resume", name, check=False)
        run("stop", "policy-disabled", check=False)
        run("rm", "policy-disabled", "--force", check=False)
        run("stop", name, check=False)
        run("rm", name, "--force", check=False)
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()

# /// script
# requires-python = ">=3.10"
# dependencies = ["cbor2"]
# ///
"""Qualify live TCP/UDP port edits and retained TCP streams against a real VM.

Run with uv run, a signed CLI and matching firmware. --out must be a new,
short path (e.g. /private/tmp/msb-live-ports) used only for this test's state.
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

import cbor2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msb", required=True)
    parser.add_argument("--firmware", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    home = Path(args.out).resolve()
    home.mkdir(parents=True, exist_ok=False)
    (home / "config.json").write_text("{}")
    managed = (
        Path("/Library/Application Support/microsandbox/managed.json")
        if os.uname().sysname == "Darwin"
        else Path("/etc/microsandbox/managed.json")
    )
    assert not managed.exists(), "Refusing ambient managed configuration"
    binary = str(Path(args.msb).resolve())
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("MSB_", "MICROSANDBOX_"))
    }
    env.update(
        MSB_HOME=str(home),
        MSB_PATH=binary,
        MSB_BACKEND="local",
        MSB_CONFIG_PATH=str(home / "config.json"),
        MSB_LIBKRUNFW_PATH=str(Path(args.firmware).resolve()),
    )
    name = "live-ports"

    def run(*command, check=True):
        result = subprocess.run(
            [binary, *command], env=env, capture_output=True, text=True, timeout=180
        )
        with (home / "commands.jsonl").open("a") as log:
            log.write(
                json.dumps(
                    dict(
                        args=command,
                        code=result.returncode,
                        stdout=result.stdout,
                        stderr=result.stderr,
                    )
                )
                + "\n"
            )
        if check and result.returncode:
            raise AssertionError(f"{command}: {result.stderr}\n{result.stdout}")
        return result

    def state():
        return json.loads(run("inspect", name, "--format", "json").stdout)

    def patch(ports, *flags):
        path = home / "ports.json"
        path.write_text(json.dumps({"ports_replace": ports}))
        run("modify", name, "--net-conf", str(path), *flags)

    def mapping(host, guest, protocol="tcp"):
        return dict(
            host_bind="127.0.0.1", host_port=host, guest_port=guest, protocol=protocol
        )

    def direct_update(ports, **settings):
        endpoint = (
            home
            / "run/sandboxes"
            / hashlib.sha256(name.encode()).hexdigest()[:24]
            / "control.sock"
        )
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(10)
            stream.connect(str(endpoint))

            def read(n):
                data = b""
                while len(data) < n:
                    chunk = stream.recv(n - len(data))
                    assert chunk, "control stream closed"
                    data += chunk
                return data

            def exchange(version, identifier, kind, payload):
                body = cbor2.dumps(dict(v=version, t=kind, p=cbor2.dumps(payload)))
                stream.sendall(struct.pack(">IIB", len(body) + 5, identifier, 0) + body)
                size = struct.unpack(">I", read(4))[0]
                assert 5 <= size <= 4 * 1024 * 1024
                response = read(size)
                assert struct.unpack(">IB", response[:5]) == (identifier, 1)
                envelope = cbor2.loads(response[5:])
                return envelope["t"], cbor2.loads(envelope["p"])

            kind, welcome = exchange(
                1,
                0,
                "control.hello",
                dict(
                    protocol="msb.control",
                    min_generation=3,
                    max_generation=3,
                    max_frame_size=4 * 1024 * 1024,
                    max_in_flight=1,
                ),
            )
            assert kind == "control.welcome" and welcome["generation"] == 3
            return exchange(3, 1, "control.network.modify",
                            {"modification": {"ports_replace": ports, **settings}})

    def echo(stream, expected):
        stream.sendall(b"ping\n")
        response = b""
        while not response.endswith(b"\n"):
            chunk = stream.recv(64)
            assert chunk, "established stream closed"
            response += chunk
        assert response == expected + b":ping\n", response

    def refused(port):
        with socket.socket() as stream:
            stream.settimeout(1)
            assert stream.connect_ex(("127.0.0.1", port)) != 0, (
                "removed listener still accepts"
            )

    server_code = """import socketserver, threading, time
class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(str(self.server.server_address[1]).encode()+b":"+line)
            self.wfile.flush()
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(str(self.server.server_address[1]).encode()+b":"+data, self.client_address)
for port in (8080,8081):
    for cls, handler in ((socketserver.ThreadingTCPServer,TCP),(socketserver.ThreadingUDPServer,UDP)):
        server=cls(("0.0.0.0",port),handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
open("/dev/shm/live-ports-ready","w").write("alive")
while True: time.sleep(60)
"""
    process = None
    try:
        run("create", "python:3.12-alpine", "--name", name)
        process = subprocess.Popen(
            [binary, "exec", name, "--", "python", "-c", server_code],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        for _ in range(50):
            if (
                run(
                    "exec",
                    name,
                    "--",
                    "test",
                    "-f",
                    "/dev/shm/live-ports-ready",
                    check=False,
                ).returncode
                == 0
            ):
                break
            time.sleep(0.1)
        else:
            raise AssertionError("guest server did not start")
        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            host = candidate.getsockname()[1]
        initial = [mapping(host, 8080), mapping(host, 8080, "udp")]
        patch(initial)
        with ExitStack() as stack:
            first = stack.enter_context(
                socket.create_connection(("127.0.0.1", host), timeout=3)
            )
            echo(first, b"8080")
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.settimeout(3)
            udp.sendto(b"ping", ("127.0.0.1", host))
            assert udp.recv(64) == b"8080:ping"
            target = [mapping(host, 8081), mapping(host, 8081, "udp")]
            patch(target)
            echo(first, b"8080")
            second = stack.enter_context(
                socket.create_connection(("127.0.0.1", host), timeout=3)
            )
            echo(second, b"8081")
            udp.sendto(b"ping", ("127.0.0.1", host))
            assert udp.recv(64) == b"8081:ping"
            run("pause", name)
            try:
                kind, error = direct_update([])
                assert kind == "control.error" and error["code"] == "runtime_busy", (
                    error
                )
            finally:
                run("resume", name)
            echo(first, b"8080")
            current = state()
            assert (
                current["active_config"]["network"]["ports"]
                == current["config"]["network"]["ports"]
            )
            # Bypass SDK preflight to exercise the runtime's all-or-nothing bind.
            with socket.socket() as occupied, socket.socket() as available:
                occupied.bind(("127.0.0.1", 0))
                occupied.listen()
                available.bind(("127.0.0.1", 0))
                spare = available.getsockname()[1]
                available.close()
                kind, error = direct_update(
                    [
                        mapping(host, 8080),
                        mapping(spare, 8080),
                        mapping(occupied.getsockname()[1], 8080),
                    ],
                    max_inbound_tcp_connections=1,
                )
                assert (
                    kind == "control.error" and error["code"] == "ports_update_rejected"
                ), error
                # The two established streams already exceed the proposed cap.
                # A fresh connection must still work after the combined edit failed.
                refused(spare)
                with socket.create_connection(("127.0.0.1", host), timeout=3) as fresh:
                    echo(fresh, b"8081")
                assert state()["config"] == current["config"]
            # A lost reply/save can leave runtime state different from recorded state.
            # Explicit full replacement must reconcile even when the saved target matches.
            kind, _ = direct_update(initial)
            assert kind == "control.network.modify.result"
            patch(target)
            with socket.create_connection(("127.0.0.1", host), timeout=3) as fresh:
                echo(fresh, b"8081")
            # Deferral must not stop the current listener.
            patch([], "--next-start")
            echo(first, b"8080")
            with socket.create_connection(("127.0.0.1", host), timeout=3) as fresh:
                echo(fresh, b"8081")
            assert any(
                "live port replacement" in row["effect"]
                for row in state()["pending_changes"]
                if row["field"] == "network.ports"
            )
            # Applying the saved target now removes listeners, not accepted TCP streams.
            patch([])
            refused(host)
            echo(first, b"8080")
            echo(second, b"8081")
            udp.sendto(b"ping", ("127.0.0.1", host))
            try:
                udp.recv(64)
                raise AssertionError("removed UDP mapping still responds")
            except (TimeoutError, ConnectionRefusedError):
                pass
            final = state()
            assert final["active_config"]["network"]["ports"] == []
            run("exec", name, "--", "cat", "/dev/shm/live-ports-ready")
        print(
            "PASS: live add, retarget, remove, TCP retention, UDP, atomic bind failure and next-start",
            flush=True,
        )
    finally:
        run("remove", name, "--force", check=False)
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    main()

"""Cross-SDK modify qualification using fresh native builds and isolated real VMs.

Each adapter calls public SDK APIs. The CLI independently observes persisted and
active state, and guest/host probes check live effects. Logs remain under --out.
Never point this runner at an existing state directory.
"""

import argparse
import copy
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import select
import struct
import ssl
import subprocess
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent


def camel(key):
    return re.sub(r"_([a-z])", lambda m: m[1].upper(), key)


def convert(value, language, key=""):
    if isinstance(value, list):
        return [convert(v, language, key) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for k, v in value.items():
        if language == "go" and v is None:
            out["Clear" + camel(k)[0].upper() + camel(k)[1:]] = True
            continue
        name = camel(k) if language in ("node", "go") else k
        if language == "node":
            name = {"trustHostCas": "trustHostCAs", "hostBind": "hostBind"}.get(
                name, name
            )
        if language == "go":
            name = {"hostBind": "Bind", "refillTimeMs": "RefillTime"}.get(name, name)
            if k == "refill_time_ms":
                v *= 1_000_000
        if language == "python" and k == "host_bind":
            name = "bind"
        out[name] = convert(v, language, k)
    return out


def rule_wire(rule, language):
    action, group, port = rule["action"], rule["destination"], rule.get("port")
    if language in ("node", "rust"):
        return {
            "action": action,
            "direction": "egress",
            "destination": {"kind": "group", "group": group}
            if language == "node"
            else {"group": group},
            "protocols": [rule.get("protocol", "tcp")] if port else [],
            "ports": [{"start": port, "end": port}] if port else [],
        }
    return {
        "action": action,
        "direction": "egress",
        "destination": group,
        **(
            {
                "protocol": rule.get("protocol", "tcp"),
                "port": str(port) if language == "go" else port,
            }
            if port
            else {}
        ),
    }


def request_for(name, patch, language, policy, dry_run, connected):
    patch = copy.deepcopy(patch)
    net = patch.get("network", {})
    for key in ("rules_add", "rules_prepend", "rules_remove", "rules_replace"):
        if key in net:
            net[key] = [rule_wire(r, language) for r in net[key]]
    if "replace" in net:
        net["replace"]["rules"] = [
            rule_wire(r, language) for r in net["replace"].get("rules", [])
        ]
    request = {"name": name, "connected": connected}
    if language == "rust":
        for key in ("memory", "max_memory", "root_disk_size"):
            if key in patch:
                patch[key + "_mib"] = patch.pop(key)
        if "env" in patch:
            patch["env"] = [{"key": k, "value": v} for k, v in patch["env"].items()]
        if "labels" in patch:
            patch["labels"] = list(patch["labels"].items())
        if "secrets" in patch:
            patch["secrets"] = [
                dict(name=name, **spec) for name, spec in patch["secrets"].items()
            ]
            for spec in patch["secrets"]:
                if "env" in spec:
                    spec["source"] = {"kind": "env", "var": spec.pop("env")}
        request.update(patch=patch, policy=policy, dry_run=dry_run)
    else:
        if language == "python":
            for key in (
                "env_remove",
                "labels_remove",
                "secrets_remove",
                "ports_remove",
            ):
                if key in patch:
                    patch[key.replace("_remove", "_rm")] = patch.pop(key)
        if language == "go":
            for key, to in [
                ("memory", "MemoryMiB"),
                ("max_memory", "MaxMemoryMiB"),
                ("root_disk_size", "RootDiskSizeMiB"),
            ]:
                if key in patch:
                    patch[to] = patch.pop(key)
            if "outbound_proxy" in net and net["outbound_proxy"] is not None:
                request["proxy"] = net.pop("outbound_proxy")
        patch = convert(patch, language)
        patch["policy"] = policy
        patch["dryRun" if language in ("node", "go") else "dry_run"] = dry_run
        request["patch"] = patch
    return request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--languages", nargs="+", default=["rust", "node", "python", "go"]
    )
    parser.add_argument("--rust-adapter", required=True)
    parser.add_argument("--go-adapter", required=True)
    parser.add_argument("--firmware", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    managed = (
        Path("/Library/Application Support/microsandbox/managed.json")
        if os.uname().sysname == "Darwin"
        else Path("/etc/microsandbox/managed.json")
    )
    assert not managed.exists(), (
        "Refusing ambient managed configuration; audit isolation first"
    )
    binary = ROOT / "build/msb"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("MSB_", "MICROSANDBOX_"))
    }
    env.update(
        MSB_HOME=str(out),
        MSB_CONFIG_PATH=str(out / "config.json"),
        MSB_PATH=str(binary),
        MSB_LIBKRUNFW_PATH=str(Path(args.firmware).resolve()),
        MSB_BACKEND="local",
        MICROSANDBOX_FFI_PATH=str(ROOT / "target/debug/libmicrosandbox_go_ffi.dylib"),
    )
    (out / "config.json").write_text(json.dumps({"home": str(out)}))
    adapters = {
        "rust": [args.rust_adapter],
        "go": [args.go_adapter],
        "node": ["node", str(HERE / "node.mjs")],
        "python": [str(ROOT / "sdk/python/.venv/bin/python"), str(HERE / "python.py")],
    }
    passed = []

    def run(command, request=None, check=True, timeout=240):
        result = subprocess.run(
            command,
            input=None if request is None else json.dumps(request),
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        with (out / "commands.jsonl").open("a") as log:
            log.write(
                json.dumps(
                    {
                        "command": command,
                        "request": request,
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

    def cli(*command, **kwargs):
        return run([str(binary), *map(str, command)], **kwargs)

    def record(language, case):
        passed.append({"sdk": language, "case": case})
        (out / "results.json").write_text(json.dumps(passed, indent=2))
        print(f"PASS {language} {case}", flush=True)

    received_headers = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            received_headers.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"modify-ok")

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tls_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    cert, key = out / "upstream.pem", out / "upstream.key"
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=host.microsandbox.internal",
            "-addext",
            "subjectAltName=DNS:host.microsandbox.internal",
        ]
    )
    leaf, leaf_key, csr = out / "leaf.pem", out / "leaf.key", out / "leaf.csr"
    extensions = out / "leaf.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:host.microsandbox.internal\n"
    )
    run(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(leaf_key),
            "-out",
            str(csr),
            "-subj",
            "/CN=host.microsandbox.internal",
        ]
    )
    run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(cert),
            "-CAkey",
            str(key),
            "-CAcreateserial",
            "-out",
            str(leaf),
            "-days",
            "1",
            "-extfile",
            str(extensions),
        ]
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf, leaf_key)
    tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
    threading.Thread(target=tls_server.serve_forever, daemon=True).start()
    tls_port = tls_server.server_address[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.2)
    udp_stop = threading.Event()

    def echo():
        while not udp_stop.is_set():
            try:
                data, peer = udp.recvfrom(1024)
                udp.sendto(data, peer)
            except socket.timeout:
                pass

    threading.Thread(target=echo, daemon=True).start()
    udp_port = udp.getsockname()[1]
    proxy_connections = []

    class ConnectProxy(socketserver.BaseRequestHandler):
        def handle(self):
            header = b""
            while b"\r\n\r\n" not in header:
                data = self.request.recv(1024)
                if not data or len(header) > 8192:
                    return
                header += data
            method, target, _ = header.split(b"\r\n", 1)[0].split()
            target_port = int(target.rsplit(b":", 1)[1])
            assert method == b"CONNECT" and target_port in (
                server.server_address[1],
                tls_port,
            ), target
            proxy_connections.append(target)
            with socket.create_connection(("127.0.0.1", target_port)) as upstream:
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                sockets = [self.request, upstream]
                while True:
                    readable, _, _ = select.select(sockets, [], [], 10)
                    if not readable:
                        return
                    for current in readable:
                        data = current.recv(65536)
                        if not data:
                            return
                        (upstream if current is self.request else self.request).sendall(
                            data
                        )

    proxy_server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), ConnectProxy)
    proxy_server.daemon_threads = True
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()

    class Resolver(socketserver.BaseRequestHandler):
        def handle(self):
            query, connection = self.request
            # Controlled A-record response; no external resolver is contacted.
            question = query[12:]
            answer = (
                b"\xc0\x0c"
                + struct.pack("!HHIH", 1, 1, 30, 4)
                + socket.inet_aton("93.184.216.34")
            )
            response = (
                query[:2]
                + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                + question
                + answer
            )
            connection.sendto(response, self.client_address)

    resolver = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Resolver)
    threading.Thread(target=resolver.serve_forever, daemon=True).start()
    port = server.server_address[1]
    allow = {"action": "allow", "destination": "host", "port": port}
    deny = {"action": "deny", "destination": "host", "port": port}
    try:
        for language in args.languages:
            name = "modify-" + language

            def state():
                value = json.loads(cli("inspect", name, "--format", "json").stdout)
                # Inspect uses the persisted config schema, not the sparse request schema.
                for key in ("config", "active_config"):
                    if value.get(key):
                        net = value[key]["network"]
                        net["max_tcp_connections"] = net.pop("max_connections", None)
                        if "secrets" in net:
                            net["secret_violation_action"] = net["secrets"][
                                "violation_action"
                            ]
                return value

            def modify(
                patch, policy="no_restart", dry_run=False, connected=False, check=True
            ):
                result = run(
                    adapters[language],
                    request_for(name, patch, language, policy, dry_run, connected),
                    check=check,
                )
                return json.loads(result.stdout) if result.returncode == 0 else result

            def guest(code, check=True):
                return cli("exec", name, "--", "python", "-c", code, check=check)

            def probe(allowed):
                r = guest(
                    f"import urllib.request; assert urllib.request.urlopen('http://host.microsandbox.internal:{port}',timeout=3).read()==b'modify-ok'",
                    check=False,
                )
                assert (r.returncode == 0) == allowed, r.stderr
                guest("print('alive')")

            try:
                cli(
                    "create",
                    "python:3.12-alpine",
                    "--name",
                    name,
                    "--cpus",
                    "1",
                    "--max-cpus",
                    "2",
                    "--memory",
                    "512M",
                    "--max-memory",
                    "1G",
                )
                initial = state()
                plan = modify({"labels": {"test": "preview"}}, dry_run=True)
                assert not plan["applied"] and state()["config"] == initial["config"]
                record(language, "dry-run leaves saved config unchanged")
                modify(
                    {
                        "env": {"MODIFY_PROBE": "updated"},
                        "labels": {"test": "live"},
                        "workdir": "/tmp",
                    },
                    connected=True,
                    policy="restart",
                )
                guest(
                    "import os; assert os.environ['MODIFY_PROBE']=='updated'; assert os.getcwd()=='/tmp'"
                )
                assert state()["config"]["labels"]["test"] == "live"
                modify(
                    {"env_remove": ["MODIFY_PROBE"], "labels_remove": ["test"]},
                    policy="restart",
                )
                guest("import os; assert 'MODIFY_PROBE' not in os.environ")
                record(
                    language,
                    "connected and handle env/workdir/labels restart and removal",
                )
                # Guest counters establish that resource changes reached the VM.
                guest("open('/dev/shm/modify-marker','w').write('survives')")
                old_memory = int(
                    guest(
                        "print(int(open('/proc/meminfo').read().split('MemTotal:')[1].split()[0]))"
                    ).stdout.strip()
                )
                modify({"cpus": 2, "memory": 768})
                for _ in range(30):
                    cpus = int(guest("import os; print(os.cpu_count())").stdout.strip())
                    if cpus == 2:
                        break
                    time.sleep(1)
                assert cpus == 2, cpus
                guest("assert open('/dev/shm/modify-marker').read()=='survives'")
                for _ in range(30):
                    memory = int(
                        guest(
                            "print(int(open('/proc/meminfo').read().split('MemTotal:')[1].split()[0]))"
                        ).stdout.strip()
                    )
                    if memory > old_memory + 128 * 1024:
                        break
                    time.sleep(1)
                assert memory > old_memory + 128 * 1024, (old_memory, memory)
                before = state()["config"]
                rejected = modify({"max_cpus": 3, "max_memory": 1536}, check=False)
                assert rejected.returncode != 0 and state()["config"] == before
                modify({"max_cpus": 3, "max_memory": 1536}, policy="restart")
                assert state()["active_config"]["resources"]["max_cpus"] == 3
                assert state()["active_config"]["resources"]["max_memory_mib"] == 1536
                record(language, "live CPU/memory and restart-only capacity changes")
                size = int(
                    guest(
                        "import os; s=os.statvfs('/'); print(s.f_blocks*s.f_frsize)"
                    ).stdout.strip()
                )
                guest("open('/dev/shm/disk-marker','w').write('live')")
                modify({"root_disk_size": 5120})
                grown = int(
                    guest(
                        "import os; s=os.statvfs('/'); print(s.f_blocks*s.f_frsize); assert open('/dev/shm/disk-marker').read()=='live'"
                    ).stdout.strip()
                )
                assert grown > size + 512 * 1024 * 1024, (size, grown)
                rejected = modify({"root_disk_size": 1024}, check=False)
                assert rejected.returncode != 0
                record(language, "live root disk growth and shrink rejection")
                probe(False)
                modify({"network": {"rules_add": [allow]}})
                probe(True)
                modify({"network": {"rules_prepend": [deny]}})
                probe(False)
                modify({"network": {"rules_remove": [deny]}})
                probe(True)
                modify({"network": {"rules_replace": []}})
                probe(False)
                modify(
                    {
                        "network": {
                            "replace": {
                                "default_egress": "deny",
                                "default_ingress": "allow",
                                "rules": [allow],
                            }
                        }
                    }
                )
                probe(True)
                record(
                    language, "live policy add/prepend/remove/clear/full replacement"
                )
                before = state()["config"]
                bad = modify(
                    {"network": {"rules_replace": [], "rules_add": [allow]}},
                    check=False,
                )
                assert bad.returncode != 0 and state()["config"] == before
                record(language, "conflicting policy operations are atomic")
                udp_rule = {
                    "action": "allow",
                    "destination": "host",
                    "port": udp_port,
                    "protocol": "udp",
                }
                udp_code = f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.bind(('0.0.0.0',42000)); s.sendto(b'modify-udp',('host.microsandbox.internal',{udp_port})); assert s.recv(128)==b'modify-udp'"
                modify({"network": {"rules_add": [udp_rule]}})
                guest(udp_code)
                modify({"network": {"rules_remove": [udp_rule]}})
                assert guest(udp_code, check=False).returncode != 0
                guest("print('alive')")
                modify({"network": {"rules_add": [udp_rule]}})
                guest(udp_code)
                record(language, "live UDP policy changes affect an existing tuple")
                guest("open('/dev/shm/dns-marker','w').write('live')")
                modify({"network": {"dns": {"query_timeout_ms": 6000}}})
                guest("assert open('/dev/shm/dns-marker').read() == 'live'")
                before = state()
                assert before["active_config"]["network"]["dns"]["query_timeout_ms"] == 6000
                change = {"network": {"dns": {"query_timeout_ms": 7000}}}
                modify(change, policy="next_start")
                deferred = state()
                assert deferred["config"]["network"]["dns"]["query_timeout_ms"] == 7000
                assert deferred["active_config"]["network"].get("dns") == before[
                    "active_config"
                ]["network"].get("dns")
                probe(True)
                modify(
                    {"network": {"dns": {"query_timeout_ms": 8000}}}, policy="restart"
                )
                assert (
                    state()["active_config"]["network"]["dns"]["query_timeout_ms"]
                    == 8000
                )
                probe(True)
                record(
                    language,
                    "live DNS timeout, next-start isolation, and restart",
                )
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    published = listener.getsockname()[1]
                binding = {
                    "host_port": published,
                    "guest_port": 8080,
                    "host_bind": "127.0.0.1",
                    "protocol": "tcp",
                }
                endpoint = {k: v for k, v in binding.items() if k != "guest_port"}

                guest(
                    "import subprocess,sys; subprocess.Popen([sys.executable, '-m', 'http.server', '8080'],"
                    "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)"
                )

                def published_probe(allowed):
                    success = False
                    for _ in range(30 if allowed else 2):
                        try:
                            with urllib.request.urlopen(
                                f"http://127.0.0.1:{published}/", timeout=1
                            ) as response:
                                success = response.status == 200
                            break
                        except (OSError, urllib.error.URLError):
                            time.sleep(0.1)
                    assert success == allowed, ("published port", allowed, success)

                modify({"ports": [binding]})
                published_probe(True)
                modify(
                    {"network": {"default_ingress": "deny", "default_egress": "allow"}}
                )
                assert (
                    state()["config"]["network"]["policy"]["default_egress"] == "allow"
                )
                published_probe(False)
                modify(
                    {"network": {"default_ingress": "allow", "default_egress": "deny"}}
                )
                published_probe(True)
                modify({"network": {"max_inbound_tcp_connections": 1, "ports_replace": [{**binding, "guest_port": 8081}]}})
                server_code = (
                    "import socket,threading; s=socket.socket(); "
                    "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
                    "s.bind(('0.0.0.0',8081)); s.listen(4); "
                    "open('/dev/shm/cap-listener','w').close(); "
                    "c1,_=s.accept(); "
                    "t=threading.Thread(target=lambda:(lambda c:(c.sendall(b'second'),c.close()))(s.accept()[0])); "
                    "t.start(); "
                    "c1.sendall(b'ready'); assert c1.recv(32)==b'finish'; c1.sendall(b'done'); c1.close(); "
                    "t.join(5)"
                )
                process = subprocess.Popen(
                    [str(binary), "exec", name, "--", "python", "-c", server_code],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                try:
                    # Wait for the guest listener before using the single allowed slot.
                    for _ in range(30):
                        ready = guest(
                            "import os; assert os.path.isfile('/dev/shm/cap-listener')", check=False
                        )
                        if ready.returncode == 0:
                            break
                        time.sleep(0.1)
                    assert ready.returncode == 0
                    with socket.create_connection(
                        ("127.0.0.1", published), timeout=3
                    ) as first:
                        assert first.recv(5) == b"ready"
                        with socket.create_connection(
                            ("127.0.0.1", published), timeout=3
                        ) as second:
                            # Inbound cap queues excess connections until an active slot frees.
                            second.settimeout(0.5)
                            try:
                                data = second.recv(6)
                                raise AssertionError(
                                    f"excess inbound connection was admitted while slot was held: {data!r}"
                                )
                            except TimeoutError:
                                pass
                            first.sendall(b"finish")
                            assert first.recv(4) == b"done"
                            first.close()
                            second.settimeout(3)
                            assert second.recv(6) == b"second"
                    assert process.wait(timeout=5) == 0
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=5)
                modify({"network": {"max_inbound_tcp_connections": None, "ports_replace": [binding]}})
                assert (
                    state()["active_config"]["network"].get(
                        "max_inbound_tcp_connections"
                    )
                    is None
                )
                published_probe(True)
                record(
                    language,
                    "inbound TCP cap enforces one active connection and can be cleared",
                )
                modify({"ports_remove": [endpoint]})
                published_probe(False)
                modify({"network": {"ports_add": [binding]}})
                published_probe(True)
                modify({"network": {"ports_remove": [binding]}})
                published_probe(False)
                modify({"network": {"ports_replace": [binding]}})
                published_probe(True)
                modify({"network": {"ports_replace": []}})
                published_probe(False)
                record(
                    language,
                    "flat and nested port add/remove/replace forward real traffic",
                )
                # Read the guest's effective trust store through OpenSSL. A live edit
                # must preserve the existing roots and the running guest.
                roots = "import ssl; roots=set(ssl.create_default_context().get_ca_certs(binary_form=True)); "
                initial_roots = "/dev/shm/modify-roots"
                guest(roots + f"import pickle; pickle.dump(roots, open('{initial_roots}', 'wb'))")
                ca_der = ssl.PEM_cert_to_DER_cert(cert.read_text())
                modify({"network": {"tls": {"enabled": True, "intercept_ca": {
                    "cert_path": str(cert), "key_path": str(key),
                }}}})
                guest(roots + f"import pickle; assert roots == pickle.load(open('{initial_roots}', 'rb')) | {{{ca_der!r}}}")
                modify({"network": {"tls": {"enabled": False, "intercept_ca": {
                    "cert_path": None, "key_path": None,
                }}}})
                guest(roots + f"import pickle; assert roots == pickle.load(open('{initial_roots}', 'rb'))")
                record(language, "live TLS enable and removal preserve the guest's original trusted roots")
                modify(
                    {
                        "secrets": {
                            "API_KEY": {
                                "value": "synthetic-old",
                                "placeholder": "MSB_MODIFY_TOKEN",
                                "allowed_hosts": ["host.microsandbox.internal"],
                            }
                        },
                        "network": {
                            "rules_add": [
                                {
                                    "action": "allow",
                                    "destination": "host",
                                    "port": tls_port,
                                }
                            ],
                            "tls": {
                                "enabled": True,
                                "intercepted_ports": [tls_port],
                                "verify_upstream": False,
                            },
                        },
                    },
                    policy="restart",
                )
                guest(
                    "import os; assert os.environ['API_KEY']=='MSB_MODIFY_TOKEN'; open('/dev/shm/secret-marker','w').write('live')"
                )

                def secret_probe(expected):
                    received_headers.clear()
                    code = f"import os,ssl,urllib.request; req=urllib.request.Request('https://host.microsandbox.internal:{tls_port}', headers={{'Authorization':'Bearer '+os.environ['API_KEY']}}); assert urllib.request.urlopen(req,context=ssl._create_unverified_context(),timeout=5).read()==b'modify-ok'"
                    guest(code, check=expected is not None)
                    if expected is not None:
                        assert (
                            received_headers[-1]["Authorization"]
                            == "Bearer " + expected
                        ), received_headers
                    else:
                        assert all(
                            h.get("Authorization")
                            not in ("Bearer synthetic-new", "Bearer synthetic-env")
                            for h in received_headers
                        ), received_headers

                secret_probe("synthetic-old")
                modify(
                    {
                        "network": {
                            "tls": {
                                "verify_upstream": True,
                                "upstream_ca_cert": [str(cert)],
                                "scoped_upstream_ca_cert": [
                                    {
                                        "pattern": "host.microsandbox.internal",
                                        "path": str(cert),
                                    }
                                ],
                                "scoped_verify_upstream": [
                                    {
                                        "pattern": "host.microsandbox.internal",
                                        "verify": True,
                                    }
                                ],
                                "intercept_ca": {
                                    "cert_path": str(cert),
                                    "key_path": str(key),
                                },
                            }
                        }
                    },
                )
                secret_probe("synthetic-old")
                # Both command paths should pick up the newly installed CA.
                verify_tls = (
                    "import os, urllib.request; "
                    "assert os.path.isfile(os.environ['SSL_CERT_FILE']); "
                    f"assert urllib.request.urlopen('https://host.microsandbox.internal:{tls_port}', timeout=5).read() == b'modify-ok'"
                )
                guest(verify_tls)
                cli("exec", "--tty", name, "--", "python", "-c", verify_tls)
                guest("assert open('/dev/shm/secret-marker').read()=='live'")
                record(
                    language,
                    "TLS trust, scoped verification and custom interception CA apply",
                )
                modify(
                    {"secrets": {"API_KEY": {"value": "synthetic-new"}}}, connected=True
                )
                secret_probe("synthetic-new")
                guest("assert open('/dev/shm/secret-marker').read()=='live'")
                env["MSB_QUAL_SECRET_VALUE"] = "synthetic-env"
                modify({"secrets": {"API_KEY": {"env": "MSB_QUAL_SECRET_VALUE"}}})
                secret_probe("synthetic-env")
                modify(
                    {"secrets": {"API_KEY": {"placeholder": "MSB_NEW_TOKEN"}}},
                    policy="restart",
                )
                guest(
                    "import os; assert os.environ['API_KEY']=='MSB_NEW_TOKEN'; open('/dev/shm/secret-marker','w').write('live')"
                )
                secret_probe("synthetic-env")
                modify({"secrets_remove": ["API_KEY"]})
                secret_probe(None)
                guest("assert open('/dev/shm/secret-marker').read()=='live'")
                record(
                    language,
                    "secret add, live rotation and removal verified by TLS upstream",
                )
                modify({"network": {"enabled": False}}, policy="restart")
                probe(False)
                saved_policy = state()["config"]["network"]["policy"]
                modify({"network": {"enabled": True}}, policy="restart")
                assert state()["config"]["network"]["policy"] == saved_policy
                probe(True)
                record(
                    language,
                    "network disable/re-enable preserves policy and restores traffic",
                )
                proxy_address = f"127.0.0.1:{proxy_server.server_address[1]}"
                modify(
                    {
                        "network": {
                            "outbound_proxy": {
                                "protocol": "http_connect",
                                "address": proxy_address,
                            },
                            "default_egress": "allow",
                        }
                    },
                )
                count = len(proxy_connections)
                # Host-local destinations intentionally bypass outbound proxies.
                # The fixture terminates this documentation-only address locally.
                guest(
                    f"import urllib.request; assert urllib.request.urlopen('http://198.51.100.1:{port}',timeout=5).read()==b'modify-ok'"
                )
                assert len(proxy_connections) > count
                modify(
                    {"network": {"outbound_proxy": None, "default_egress": "deny"}},
                )
                assert state()["active_config"]["network"].get("outbound_proxy") is None
                count = len(proxy_connections)
                probe(True)
                assert len(proxy_connections) == count
                record(
                    language,
                    "outbound proxy applies and clears with real CONNECT traffic",
                )
                resolver_address = f"127.0.0.1:{resolver.server_address[1]}"
                dns_allow = {
                    "action": "allow",
                    "destination": "host",
                    "port": 53,
                    "protocol": "udp",
                }
                modify(
                    {
                        "network": {
                            "dns": {
                                "nameservers": [resolver_address],
                                "rebind_protection": False,
                            },
                            "rules_add": [dns_allow],
                        }
                    },
                )
                guest(
                    "import socket; assert socket.gethostbyname('qualification.example')=='93.184.216.34'"
                )
                record(language, "DNS resolver change reaches actual guest queries")
                # Every sparse leaf crosses each SDK boundary. Compare persisted values through an independent CLI read.
                settings = {
                    "enabled": True,
                    "strict": False,
                    "max_tcp_connections": 32,
                    "max_inbound_tcp_connections": 8,
                    "max_udp_connections": 16,
                    "tcp_accept_queue_size": 64,
                    "nat64_prefixes": ["64:ff9b::/96"],
                    "trust_host_cas": False,
                    "interface": {
                        "mac": [2, 0, 0, 0, 0, 9],
                        "mtu": 1400,
                        "ipv4_address": "10.0.2.15",
                        "ipv4_pool": "10.0.2.0/24",
                        "ipv6_address": "fd00::15",
                        "ipv6_pool": "fd00::/64",
                    },
                    "dns": {
                        "rebind_protection": False,
                        "nameservers": ["9.9.9.9"],
                        "query_timeout_ms": 6000,
                    },
                    "tls": {
                        "enabled": False,
                        "intercepted_ports": [443, 8443],
                        "bypass": ["example.com"],
                        "verify_upstream": False,
                        "block_quic_on_intercept": False,
                        "upstream_ca_cert": [],
                        "scoped_upstream_ca_cert": [],
                        "scoped_verify_upstream": [],
                        "cache": {"capacity": 64, "validity_hours": 12},
                    },
                    "http": {
                        "deny_response": False,
                        "deny_message": "qualification-denied",
                        "deny_response_format": "text",
                        "network_deny_message": "network request denied",
                        "secret_deny_message": "secret use denied",
                    },
                    "rate_limiter": {
                        "egress": {
                            "bandwidth": {
                                "size": 2097152,
                                "refill_time_ms": 1000,
                                "one_time_burst": 0,
                            },
                            "ops": {
                                "size": 1000,
                                "refill_time_ms": 1000,
                                "one_time_burst": 10,
                            },
                        },
                        "ingress": {
                            "bandwidth": {
                                "size": 1048576,
                                "refill_time_ms": 1000,
                                "one_time_burst": 0,
                            },
                            "ops": {
                                "size": 500,
                                "refill_time_ms": 1000,
                                "one_time_burst": 0,
                            },
                        },
                    },
                    "outbound_proxy": {
                        "protocol": "http_connect",
                        "address": "127.0.0.1:3128",
                    },
                    "secret_violation_action": "block",
                }
                active = state()["active_config"]["network"]
                modify({"network": settings}, policy="next_start")
                saved = state()["config"]["network"]

                def subset(expected, actual, path="network"):
                    for key, value in expected.items():
                        assert key in actual, (path, key, actual)
                        if isinstance(value, dict):
                            subset(value, actual[key], path + "." + key)
                        else:
                            assert actual[key] == value, (
                                path + "." + key,
                                actual[key],
                                value,
                            )

                subset(settings, saved)
                assert state()["active_config"]["network"] == active
                # An unrelated patch must preserve all prior sparse leaves.
                modify({"labels": {"sparse": "preserved"}}, policy="next_start")
                assert state()["config"]["network"] == saved
                record(
                    language,
                    "all supplied sparse settings persist and omissions preserve",
                )
                cli("restart", name)
                subset(settings, state()["active_config"]["network"])
                guest(
                    "assert open('/sys/class/net/eth0/mtu').read().strip()=='1400'; assert open('/sys/class/net/eth0/address').read().strip()=='02:00:00:00:00:09'"
                )
                addresses = cli("exec", name, "--", "ip", "addr", "show", "eth0").stdout
                assert "10.0.2.15" in addresses and "fd00::15" in addresses, addresses
                record(
                    language,
                    "deferred settings activate and guest interface uses overrides",
                )
                clears = {
                    "interface": {k: None for k in settings["interface"]},
                    "max_tcp_connections": None,
                    "max_inbound_tcp_connections": None,
                    "max_udp_connections": None,
                    "tcp_accept_queue_size": None,
                    "outbound_proxy": None,
                    "rate_limiter": None,
                    "http": {"deny_message": None, "network_deny_message": None, "secret_deny_message": None},
                    "tls": {
                        "bypass": [],
                        "intercepted_ports": [],
                        "intercept_ca": {"cert_path": None, "key_path": None},
                    },
                    "dns": {"nameservers": []},
                    "nat64_prefixes": [],
                }
                modify({"network": clears}, policy="next_start")
                saved = state()["config"]["network"]

                def cleared(expected, actual):
                    for key, value in expected.items():
                        if isinstance(value, dict):
                            cleared(value, actual[key])
                        elif value is None:
                            assert actual.get(key) is None, (key, actual.get(key))
                        else:
                            assert actual[key] == value, (key, actual[key])

                cleared(clears, saved)
                record(language, "nullable clears and explicit empty lists")
                cli("stop", name)
                modify({"env": {"STOPPED_CHANGE": "yes"}})
                assert state()["status"].lower() == "stopped"
                cli("start", name)
                guest("import os; assert os.environ['STOPPED_CHANGE']=='yes'")
                record(language, "stopped modifications persist without starting VM")
            finally:
                cli("remove", name, "--force", check=False)
    finally:
        server.shutdown()
        server.server_close()
        tls_server.shutdown()
        tls_server.server_close()
        proxy_server.shutdown()
        proxy_server.server_close()
        resolver.shutdown()
        resolver.server_close()
        udp_stop.set()
        time.sleep(0.25)
        udp.close()
    print(json.dumps({"passed": len(passed), "evidence": str(out)}), flush=True)


if __name__ == "__main__":
    main()

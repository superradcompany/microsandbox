"""Verify network policy enforcement and events with local sandbox VMs.

Run with the candidate Python SDK and set MSB_PATH and MSB_LIBKRUNFW_PATH
to the matching runtime and firmware. The test creates its own MSB_HOME.
Set MSB_TEST_IMAGE to override the default Alpine image.
"""

import asyncio
import http.client
import ipaddress
import json
import os
import signal
import socket
import tempfile
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler, UDPServer
from threading import Thread

from microsandbox import (
    Action,
    DestGroup,
    Destination,
    Direction,
    MicrosandboxError,
    Network,
    NetworkPolicy,
    PortBinding,
    Protocol,
    Rule,
    Sandbox,
    SandboxNotFoundError,
    SandboxStatus,
    Secret,
    ViolationAction,
)

HOST = "host.microsandbox.internal"
DNS_MARKER = "credential-check-complete.invalid"
TOKEN_NAME = "POLICY_TEST_TOKEN"
PLACEHOLDER = "$POLICY_TEST_TOKEN"
DUMMY_TOKEN = "local-fixture-secret"
BODY = "policy-test-response"


@contextmanager
def origin():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BODY.encode())

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port, requests
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def udp_origin(port):
    datagrams = []

    class Echo(BaseRequestHandler):
        def handle(self):
            data, server_socket = self.request
            datagrams.append(data)
            server_socket.sendto(data, self.client_address)

    with UDPServer(("127.0.0.1", port), Echo) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield datagrams
        finally:
            server.shutdown()
            thread.join()


@asynccontextmanager
async def sandbox(name, *, record_events=None, **options):
    instance = await Sandbox.create(
        name,
        image=os.environ.get("MSB_TEST_IMAGE", "mirror.gcr.io/library/alpine:latest"),
        memory=256,
        max_duration=120,
        record_events=None if record_events is None else ["network"] if record_events else [],
        **options,
    )
    try:
        yield instance
    finally:
        try:
            await instance.destroy(force=True, timeout=15)
        except SandboxNotFoundError:
            if not options.get("ephemeral"):
                raise


async def fetch(instance, url, *, token=None):
    args = ["-T", "3", "-qO-"]
    if token is not None:
        args += ["--header", f"Authorization: Bearer {token}"]
    return await instance.exec("wget", [*args, url], timeout=8)


async def lookup(instance, domain=HOST):
    return await instance.exec("nslookup", ["-type=A", domain], timeout=8)


def published_response(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", "/")
        return conn.getresponse().read().decode()
    except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
        return None
    finally:
        conn.close()


async def serve_guest_response(instance, port):
    # BusyBox netcat is part of the Alpine image. Inspect the listener from
    # inside the guest so readiness does not consume its one connection.
    response = f"HTTP/1.0 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n{BODY}"
    await instance.exec_detached(
        "sh", ["-c", f"printf '%b' '{response}' | nc -l -s 0.0.0.0 -p {port}"]
    )
    check = f'$2 ~ /:{port:04X}$/ && $4 == "0A" {{found=1}} END {{exit !found}}'

    async def ready():
        while not (await instance.exec("awk", [check, "/proc/net/tcp"])).success:
            await asyncio.sleep(0.05)

    await asyncio.wait_for(ready(), timeout=6)


def event_key(event):
    return event.kind, event.details["direction"], event.details["protocol"], event.details["destination"], event.outcome


async def read_until(stream, expected):
    async def read():
        records = []
        async for event in stream:
            records.append(event)
            expected.discard(event_key(event))
            if not expected:
                return records
        raise AssertionError(f"event stream ended before {expected!r}")

    try:
        return await asyncio.wait_for(read(), timeout=8)
    except asyncio.TimeoutError as error:
        raise AssertionError(f"missing events: {expected!r}") from error


async def check_network_rules(default):
    default_allow = default == Action.ALLOW
    guest_port = 8080
    with socket.socket() as port_reservation:
        port_reservation.bind(("127.0.0.1", 0))
        published_port = port_reservation.getsockname()[1]

    with (
        origin() as (open_port, open_requests),
        origin() as (closed_port, closed_requests),
        udp_origin(open_port) as open_datagrams,
        udp_origin(closed_port) as closed_datagrams,
    ):
        if default_allow:
            rules = (
                Rule.deny(port=closed_port),
                Rule.deny(destination=Destination.domain(HOST)),
                Rule.deny(direction=Direction.INGRESS, protocol=Protocol.TCP, port=guest_port),
            )
        else:
            rules = (
                Rule.allow(
                    destination=Destination.group(DestGroup.HOST),
                    port=open_port,
                ),
                *Rule.allow_dns(),
                Rule.allow(direction=Direction.INGRESS, protocol=Protocol.TCP, port=guest_port),
            )
        policy = NetworkPolicy(default_egress=default, default_ingress=default, rules=rules)
        async with sandbox(
            f"net-{default.value}",
            network=Network(policy=policy),
            ports=[PortBinding.tcp(published_port, guest_port)],
        ) as instance:
            stream = await instance.event_stream(categories=["network"], follow=True)
            route = await instance.exec("ip", ["-4", "route", "show", "default"])
            assert route.success and route.stdout_text.split()[:2] == ["default", "via"]
            gateway = str(ipaddress.IPv4Address(route.stdout_text.split()[2]))
            open_addr, closed_addr = f"{gateway}:{open_port}", f"{gateway}:{closed_port}"

            allowed = await fetch(instance, f"http://{open_addr}/allowed")
            denied = await fetch(instance, f"http://{closed_addr}/denied")
            assert allowed.success and allowed.stdout_text == BODY
            assert open_requests == [("/allowed", None)]
            assert not denied.success and not closed_requests

            for port in (open_port, closed_port):
                await instance.exec(
                    "nc",
                    ["-u", "-w", "1", gateway, str(port)],
                    stdin=b"policy-udp-check",
                    timeout=5,
                )
            assert open_datagrams == [b"policy-udp-check"]
            assert not closed_datagrams

            answer = await lookup(instance)
            assert answer.success != default_allow, answer.stdout_text
            if answer.success:
                assert f"Address: {gateway}" in answer.stdout_text, answer.stdout_text

            await serve_guest_response(instance, guest_port)
            inbound = await asyncio.to_thread(published_response, published_port)
            assert inbound == (None if default_allow else BODY)

            dns_outcome = "denied" if default_allow else "allowed"
            ingress_outcome = "denied" if default_allow else "allowed"
            published_addr = f"127.0.0.1:{published_port}"
            await read_until(
                stream,
                {
                    ("connection", "egress", "tcp", open_addr, "allowed"),
                    ("connection", "egress", "tcp", closed_addr, "denied"),
                    ("connection", "egress", "udp", open_addr, "allowed"),
                    ("connection", "egress", "udp", closed_addr, "denied"),
                    ("dns", "egress", "udp", HOST, dns_outcome),
                    ("connection", "ingress", "tcp", published_addr, ingress_outcome),
                },
            )
            if default_allow:
                data = await replay_network_events("net-allow")
                ingress = next(
                    event for event in data
                    if event["kind"] == "connection"
                    and event["details"]["destination"] == published_addr
                )
                assert ingress["category"] == "network" and ingress["outcome"] == "denied"
                assert ingress["details"]["direction"] == "ingress"
                assert ingress["details"]["peer"].startswith("127.0.0.1:")
    print(f"PASS default {default.value} with explicit rules: DNS, TCP/UDP egress and TCP ingress")


async def check_secret(
    case, *, permitted=False, passthrough=False, violation=None, record_events=None, record_event_filters=None
):
    secret = Secret.env(
        TOKEN_NAME,
        value=DUMMY_TOKEN,
        placeholder=PLACEHOLDER,
        allow=[HOST if permitted else "other.invalid"],
        allow_placeholder_for=[HOST] if passthrough else [],
        require_tls_identity=False,
    )
    policy = NetworkPolicy(
        default_egress=Action.ALLOW,
        rules=(Rule.deny(destination=Destination.domain(DNS_MARKER)),),
    )
    async with sandbox(
        f"secret-{case}",
        record_events=record_events,
        record_event_filters=record_event_filters,
        network=Network(policy=policy),
        secrets=[secret],
        secret_violation_action=violation,
    ) as instance:
        stream = await instance.event_stream(categories=["network"], follow=True)
        with origin() as (port, requests):
            url = f"http://{HOST}:{port}"
            control = await fetch(instance, f"{url}/control")
            assert control.success and control.stdout_text == BODY

            try:
                result = await fetch(instance, f"{url}/credential", token=PLACEHOLDER)
            except MicrosandboxError:
                if violation != ViolationAction.BLOCK_AND_TERMINATE:
                    raise
            else:
                assert result.success == (permitted or passthrough)

            expected_requests = [("/control", None)]
            if permitted or passthrough:
                value = DUMMY_TOKEN if permitted else PLACEHOLDER
                expected_requests.append(("/credential", f"Bearer {value}"))
            assert requests == expected_requests, (case, requests)

            if violation == ViolationAction.BLOCK_AND_TERMINATE:
                await asyncio.wait_for(instance.wait_until_stopped(), timeout=12)
                records = [event async for event in await instance.event_stream()]
            else:
                # A distinct DNS record proves the stream passed the HTTP attempt,
                # even when the secret policy intentionally emitted nothing.
                assert not (await lookup(instance, DNS_MARKER)).success
                records = await read_until(stream, {("dns", "egress", "udp", DNS_MARKER, "denied")})
                assert await instance.status() == SandboxStatus.RUNNING

            events = [event for event in records if event.kind == "secret"]
            for event in events:
                fields = (event.details.get(key) for key in ("destination", "secret_env_var", "field", "path"))
                assert all(DUMMY_TOKEN not in (field or "") for field in fields)
            if permitted:
                assert len(events) == 1 and events[0].outcome == "substituted"
                assert events[0].details["secret_env_var"] == TOKEN_NAME
                assert events[0].details["field"] == "authorization"
                data = await replay_network_events(f"secret-{case}")
                (substitution,) = [event for event in data if event["kind"] == "secret"]
                assert substitution["category"] == "network"
                assert substitution["outcome"] == "substituted"
                assert substitution["details"]["secret_env_var"] == TOKEN_NAME
                assert substitution["details"]["field"] == "authorization"
                assert substitution["details"]["path"] == "/credential"
                assert DUMMY_TOKEN not in json.dumps(substitution)
            else:
                expected = {
                    ViolationAction.BLOCK: "blocked" if record_events is None else None,
                    ViolationAction.BLOCK_AND_LOG: "blocked_and_logged",
                    ViolationAction.BLOCK_AND_TERMINATE: "blocked_and_terminated",
                }[violation]
                if passthrough:
                    expected = "passthrough"
                assert [event.outcome for event in events] == ([expected] if expected else []), case
                if expected:
                    assert events[0].details["secret_env_var"] == TOKEN_NAME
                if passthrough:
                    assert events[0].details["path"] == "/credential"
    print(f"PASS secret {case}")


async def network_events_cli(*args, follow=False):
    flags = ["--follow"] if follow else []
    return await asyncio.create_subprocess_exec(
        os.environ["MSB_PATH"],
        "sandbox",
        "events",
        "--json",
        *args,
        *flags,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )


async def replay_network_events(*args):
    process = await network_events_cli(*args)
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=15)
    assert process.returncode == 0, stderr.decode()
    return [json.loads(line) for line in stdout.splitlines()]


async def check_recording_filters():
    root = Path(os.environ["MSB_HOME"])
    for name, selection, expected in (
        ("filter-default", ["network"], {(DNS_MARKER, "denied")}),
        (
            "filter-dns",
            [
                {
                    "category": "network",
                    "kind": "dns",
                    "directions": ["egress"],
                    "outcomes": ["allowed"],
                },
                {"category": "network", "outcomes": ["denied"]},
            ],
            {(HOST, "allowed"), (DNS_MARKER, "denied")},
        ),
    ):
        # JSON is valid YAML and avoids adding a Python YAML dependency.
        config = root / f"{name}.yaml"
        config.write_text(json.dumps(
            {"events": {"record": selection}, "network": {"policy": "open", "deny": [DNS_MARKER]}}
        ))
        process = await asyncio.create_subprocess_exec(
            os.environ["MSB_PATH"], "create", "--name", name, "--file", str(config),
            os.environ.get("MSB_TEST_IMAGE", "mirror.gcr.io/library/alpine:latest"),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(process.communicate(), timeout=60)
        assert process.returncode == 0, stderr.decode()
        instance = await Sandbox.get(name)
        try:
            # Exercise allowed DNS and connection decisions separately.
            with origin() as (port, _):
                assert (await fetch(instance, f"http://{HOST}:{port}/filter")).success
            assert (await lookup(instance)).success
            assert not (await lookup(instance, DNS_MARKER)).success
            events = await replay_network_events(name)
            assert all(event["kind"] == "dns" for event in events), events
            decisions = {(event["details"]["destination"], event["outcome"]) for event in events}
            assert decisions == expected, events

            log = root / "sandboxes" / name / "logs" / "runtime.log"
            prefix = "DEBUG microsandbox_network::policy_event: "
            raw = [
                json.loads(line.split(prefix, 1)[1])
                for line in log.read_text().splitlines()
                if prefix in line
            ]
            assert all(event["journaled"] for event in raw), raw
            assert {(event["kind"], event["outcome"], event["destination"]) for event in raw} == {
                (event["kind"], event["outcome"], event["details"]["destination"])
                for event in events
            }
        finally:
            await instance.destroy(force=True, timeout=15)
    print("PASS recording filters for the journal and runtime log")


async def check_ephemeral_policy_replay():
    name = "ephemeral-policy-violation"
    labels = {"team": "payments", "environment": "test"}
    secret = Secret.env(
        TOKEN_NAME,
        value=DUMMY_TOKEN,
        placeholder=PLACEHOLDER,
        allow=["other.invalid"],
        require_tls_identity=False,
    )
    network = Network(policy=NetworkPolicy(
        default_egress=Action.ALLOW,
        rules=(Rule.deny(destination=Destination.domain(DNS_MARKER)),),
    ))
    async with sandbox(
        name,
        ephemeral=True,
        labels=labels,
        network=network,
        secrets=[secret],
        secret_violation_action=ViolationAction.BLOCK_AND_TERMINATE,
    ) as instance:
        assert not (await lookup(instance, DNS_MARKER)).success
        with origin() as (port, requests):
            try:
                result = await fetch(instance, f"http://{HOST}:{port}/credential", token=PLACEHOLDER)
                assert not result.success
            except MicrosandboxError:
                pass  # The VM may exit before the exec response arrives.
            assert requests == []

        async def wait_for_cleanup():
            while True:
                try:
                    await Sandbox.get(name)
                except SandboxNotFoundError:
                    return
                await asyncio.sleep(0.1)

        await asyncio.wait_for(wait_for_cleanup(), timeout=15)
        home = Path(os.environ["MSB_HOME"])
        assert not (home / "sandboxes" / name).exists()

        # Each replay starts only after runtime cleanup removed the sandbox.
        named = await replay_network_events(name)
        violation, = [event for event in named if event["kind"] == "secret"]
        assert violation["outcome"] == "blocked_and_terminated"
        assert DUMMY_TOKEN not in json.dumps(violation)
        assert [event for event in await replay_network_events("--all") if event["sandbox"] == name] == named

        dns = next(event for event in named if event["details"]["destination"] == DNS_MARKER)
        resumed = await replay_network_events(name, "--from-cursor", dns["cursor"])
        assert resumed == named[named.index(dns) + 1:]
        assert violation in resumed
        sdk_resumed = [
            event async for event in await instance.event_stream(from_cursor=dns["cursor"])
        ]
        assert [event.cursor for event in sdk_resumed] == [event["cursor"] for event in resumed]

        follower = await network_events_cli("--all", follow=True)
        try:
            async def find_violation():
                async for line in follower.stdout:
                    event = json.loads(line)
                    if event["cursor"] == violation["cursor"]:
                        return event
                raise AssertionError("the node-wide listener exited before replaying the violation")

            assert await asyncio.wait_for(find_violation(), timeout=10) == violation
        finally:
            if follower.returncode is None:
                follower.send_signal(signal.SIGINT)
            _, stderr = await asyncio.wait_for(follower.communicate(), timeout=5)
            assert follower.returncode == 0, stderr.decode()

        journal_metadata = [json.loads(path.read_text()) for path in (home / "events").glob("*/*/metadata.json")]
        owner, = [item for item in journal_metadata if item["sandbox"] == name]
        assert owner["run_id"] == violation["run_id"]
        assert owner["labels"] == labels
    print("PASS ephemeral policy replay and cursor resume after deletion")


async def check_cli_aggregation():
    network = Network(policy=NetworkPolicy(default_egress=Action.DENY))
    before = "first-run.invalid"
    later = "discovered-sandbox.invalid"
    after = "restarted-sandbox.invalid"
    disabled = "recording-disabled.invalid"
    replaced = "reused-sandbox-name.invalid"

    async def expect_event(follower, name, destination):
        async def read():
            while line := await follower.stdout.readline():
                event = json.loads(line)
                if event["details"]["destination"] == destination:
                    assert event["sandbox"] == name
                    assert event["version"] == 1 and event["category"] == "network"
                    assert event["kind"] == "dns" and event["outcome"] == "denied"
                    assert event["run_id"] > 0
                    assert event["timestamp_ms"] > 0 and event["cursor"]
                    assert "destination" not in event
                    assert event["details"] == {
                        "destination": destination,
                        "direction": "egress",
                        "protocol": "udp",
                        "reason": "query_policy",
                    }
                    return event
            raise AssertionError(f"follower exited before showing {destination}")

        try:
            return await asyncio.wait_for(read(), timeout=20)
        except asyncio.TimeoutError as error:
            raise AssertionError(f"follower did not show {destination}") from error

    async with sandbox("audit-first", network=network) as first:
        follower = await network_events_cli(
            "--all", "--category", "network,network", "--category", "network", follow=True
        )
        try:
            assert not (await lookup(first, before)).success
            first_event = await expect_event(follower, "audit-first", before)

            async with sandbox("audit-late", record_events=None, network=network) as late:
                assert not (await lookup(late, later)).success
                late_event = await expect_event(follower, "audit-late", later)
                await late.stop()

                async with sandbox(
                    "audit-off", record_events=False, network=network
                ) as off:
                    assert not (await lookup(off, disabled)).success

                    restarted = await first.restart()
                    assert not (await lookup(restarted, after)).success
                    restart_event = await expect_event(follower, "audit-first", after)
                    assert first_event["run_id"] != restart_event["run_id"]

                    named = [
                        event
                        for event in await replay_network_events("audit-first")
                        if event["details"]["destination"] in {before, after}
                    ]
                    assert [
                        (event["details"]["destination"], event["run_id"])
                        for event in named
                    ] == [
                        (before, first_event["run_id"]),
                        (after, restart_event["run_id"]),
                    ]

                    cutoff = datetime.fromtimestamp(
                        (first_event["timestamp_ms"] + 1) / 1000, tz=timezone.utc
                    ).isoformat()
                    combined = await replay_network_events("--all", "--since", cutoff)
                    assert {
                        (event["sandbox"], event["details"]["destination"], event["run_id"])
                        for event in combined
                        if event["details"]["destination"] in {before, later, after, disabled}
                    } == {
                        ("audit-first", after, restart_event["run_id"]),
                        ("audit-late", later, late_event["run_id"]),
                    }

            async with sandbox("audit-late", network=network) as replacement:
                assert not (await lookup(replacement, replaced)).success
                replacement_event = await expect_event(follower, "audit-late", replaced)
                assert replacement_event["run_id"] != late_event["run_id"]
        finally:
            if follower.returncode is None:
                follower.send_signal(signal.SIGINT)
            try:
                _, stderr = await asyncio.wait_for(follower.communicate(), timeout=5)
            except asyncio.TimeoutError:
                follower.kill()
                await follower.wait()
                raise
            assert follower.returncode == 0, stderr.decode()
    print("PASS CLI discovery, restart attribution, and bounded replay")


async def main():
    for default in (Action.ALLOW, Action.DENY):
        await check_network_rules(default)

    await check_secret(
        "allowed",
        permitted=True,
        record_event_filters=[
            {"category": "network", "kind": "dns"},
            {"category": "network", "kind": "secret", "outcomes": ["substituted"]},
        ],
    )
    await check_secret("passthrough", passthrough=True, violation=ViolationAction.BLOCK_AND_LOG)
    for action in ViolationAction:
        await check_secret(action.value, violation=action)
    await check_secret("silent-block", violation=ViolationAction.BLOCK, record_events=True)
    await check_recording_filters()
    await check_cli_aggregation()
    await check_ephemeral_policy_replay()


if __name__ == "__main__":
    for variable in ("MSB_PATH", "MSB_LIBKRUNFW_PATH"):
        if not os.environ.get(variable):
            raise SystemExit(f"Set {variable} to run against the candidate runtime.")
    with tempfile.TemporaryDirectory(prefix="msb-net-", dir="/tmp") as home:
        root = Path(home).resolve()
        os.environ["MSB_HOME"] = str(root)
        config = root / "config.json"
        config.write_text(json.dumps({
            "sandbox_defaults": {
                "events": {
                    "record": [
                        {"category": "network", "outcomes": ["allowed", "denied", "substituted"]},
                        {"category": "network", "kind": "secret", "outcomes": ["blocked", "passthrough"]},
                    ]
                }
            }
        }))
        os.environ["MSB_CONFIG_PATH"] = str(config)
        os.environ["MSB_BACKEND"] = "local"
        os.environ.pop("MSB_PROFILE", None)
        asyncio.run(main())

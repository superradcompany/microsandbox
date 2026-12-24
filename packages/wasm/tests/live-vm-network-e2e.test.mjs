import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { describe, it } from "node:test";

import {
  MiB,
  NetworkBuilder,
  NetworkPolicy,
  Sandbox,
} from "../dist/index.js";
import { createNodeDirectNetBackend } from "../dist/node.js";
import { WebViewRuntimeHost } from "../dist/webview-host.js";

/** Public-routable test IPs so guest Linux sends packets out eth0 and rebindProtection stays enabled. */
const ALLOWED_PUBLIC_IP = "93.184.216.10";
const EVIL_PUBLIC_IP = "93.184.216.11";
const TARGET_PUBLIC_IP = "93.184.216.12";

function listenOnLoopback(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve(server.address().port);
    });
  });
}

function bindUdpOnLoopback(sock) {
  return new Promise((resolve, reject) => {
    sock.once("error", reject);
    sock.bind(0, "127.0.0.1", () => {
      resolve(sock.address().port);
    });
  });
}

/**
 * Wrap the direct Node backend so connections to specific synthetic public test IPs dial local
 * loopback test servers, while keeping real guest eth0 routing and DNS rebinding protection intact.
 */
function createLoopbackRemappedNet(remappedIps) {
  const base = createNodeDirectNetBackend();
  const remap = (host) => (remappedIps.has(host) ? "127.0.0.1" : host);
  return {
    lookup: base.lookup ? (name) => base.lookup(name) : undefined,
    connect(addr, events) {
      return base.connect({ host: remap(addr.host), port: addr.port }, events);
    },
    udp(addr, events) {
      return base.udp({ host: remap(addr.host), port: addr.port }, events);
    },
    close() {
      base.close?.();
    },
  };
}

function generateSelfSignedCert(commonName) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "msb-vm-e2e-tls-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  try {
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        `/CN=${commonName}`,
        "-addext",
        `subjectAltName=DNS:${commonName}`,
      ],
      { stdio: "ignore" },
    );
    return {
      key: fs.readFileSync(keyPath, "utf8"),
      cert: fs.readFileSync(certPath, "utf8"),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Start a local RFC 1035 UDP DNS responder answering A queries from `records` (`domain -> ipv4[]`). */
async function startMockDnsServer(records) {
  const server = dgram.createSocket("udp4");
  const queries = [];

  server.on("message", (msg, rinfo) => {
    let offset = 12;
    const labels = [];
    while (offset < msg.length && msg[offset] !== 0) {
      const len = msg[offset];
      labels.push(msg.subarray(offset + 1, offset + 1 + len).toString("ascii"));
      offset += 1 + len;
    }
    const qname = labels.join(".").toLowerCase();
    const qtype = msg.readUInt16BE(offset + 1);
    queries.push({ qname, qtype });

    const header = Buffer.from(msg.subarray(0, 12));
    header[2] = 0x81; // QR=1, RD=1
    header[3] = 0x80; // RA=1, NOERROR
    const question = msg.subarray(12);

    const ips = qtype === 1 ? (records[qname] ?? []) : [];
    header.writeUInt16BE(ips.length, 6); // ANCOUNT
    const answers = ips.map((ip) => {
      const octets = ip.split(".").map(Number);
      return Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, ...octets]);
    });
    server.send(Buffer.concat([header, question, ...answers]), rinfo.port, rinfo.address);
  });

  const port = await bindUdpOnLoopback(server);
  return { server, port, queries };
}

describe("Live booted Alpine Linux VM E2E: TLS MITM, secret rotation, pinned DNS, proxies, caps & rate limits", () => {
  it("runs guest HTTPS TLS MITM with auto-trusted CA, secret injection, 403 leak block, and live modify({ secrets, secretsRemove })", async () => {
    const allowedCert = generateSelfSignedCert("api.e2e.test");
    const evilCert = generateSelfSignedCert("evil.e2e.test");

    const receivedAllowed = [];
    const allowedServer = tls.createServer(
      { key: allowedCert.key, cert: allowedCert.cert },
      (sock) => {
        let req = "";
        sock.on("data", (d) => {
          req += d.toString("utf8");
          if (req.includes("\r\n\r\n")) {
            receivedAllowed.push(req);
            sock.end("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\nallowed-ok!");
          }
        });
      },
    );
    const allowedPort = await listenOnLoopback(allowedServer);

    const receivedEvil = [];
    const evilServer = tls.createServer(
      { key: evilCert.key, cert: evilCert.cert },
      (sock) => {
        sock.on("data", (d) => receivedEvil.push(d.toString("utf8")));
      },
    );
    const evilPort = await listenOnLoopback(evilServer);

    const dns = await startMockDnsServer({
      "api.e2e.test": [ALLOWED_PUBLIC_IP],
      "evil.e2e.test": [EVIL_PUBLIC_IP],
    });

    let sb = null;
    try {
      sb = await Sandbox.builder("e2e-tls-secrets")
        .image("alpine")
        .memory(MiB(128))
        .network((n) =>
          n
            .backend(createLoopbackRemappedNet(new Set([ALLOWED_PUBLIC_IP, EVIL_PUBLIC_IP])))
            .policy(NetworkPolicy.builder().defaultAllow())
            .dns((d) => d.nameservers([`127.0.0.1:${dns.port}`]).rebindProtection(true))
            .tls((t) => t.interceptedPorts([allowedPort, evilPort]).verifyUpstream(false))
            .secret((s) =>
              s
                .env("API_KEY")
                .value("sk-v1-live-guest")
                .allow("api.e2e.test"),
            ),
        )
        .replace()
        .create();

      // 1. Guest sees only the placeholder, never the real secret.
      const envOut = await sb.shell('printf "%s" "$API_KEY"');
      const placeholder = envOut.stdout();
      assert.ok(placeholder.length > 0 && placeholder !== "sk-v1-live-guest");

      // 2. Guest HTTPS request to allowed host succeeds with auto-installed MITM CA & real secret!
      const r1 = await sb.shell(
        `wget -qO- --header="Authorization: Bearer $API_KEY" https://api.e2e.test:${allowedPort}/v1`,
      );
      assert.equal(r1.code, 0, `expected allowed HTTPS request to succeed: ${r1.stderr()}`);
      assert.equal(r1.stdout(), "allowed-ok!");
      assert.equal(receivedAllowed.length, 1);
      assert.match(receivedAllowed[0], /Authorization: Bearer sk-v1-live-guest/);
      assert.ok(!receivedAllowed[0].includes(placeholder));

      // 3. Guest HTTPS leak to unauthorized host is blocked inside TLS (403) and never hits upstream!
      const rEvil = await sb.shell(
        `wget -S -O - --header="Authorization: Bearer $API_KEY" https://evil.e2e.test:${evilPort}/steal 2>&1 || true`,
      );
      assert.match(rEvil.stdout(), /403 Forbidden/);
      assert.equal(receivedEvil.length, 0, "leaked secret must never reach unauthorized upstream");

      // 4. Live modify({ secrets }) rotates the injected credential for the very next guest HTTPS call!
      await sb.modify({ secrets: [{ envVar: "API_KEY", value: "sk-v2-rotated-live" }] });
      const r2 = await sb.shell(
        `wget -qO- --header="Authorization: Bearer $API_KEY" https://api.e2e.test:${allowedPort}/v2`,
      );
      assert.equal(r2.code, 0, r2.stderr());
      assert.equal(receivedAllowed.length, 2);
      assert.match(receivedAllowed[1], /Authorization: Bearer sk-v2-rotated-live/);

      // 5. Live modify({ secrets }) narrows allowed hosts and immediately blocks api.e2e.test!
      await sb.modify({ secrets: [{ envVar: "API_KEY", allowedHosts: ["other.e2e.test"] }] });
      const rBlocked = await sb.shell(
        `wget -S -O - --header="Authorization: Bearer $API_KEY" https://api.e2e.test:${allowedPort}/v3 2>&1 || true`,
      );
      assert.match(rBlocked.stdout(), /403 Forbidden/);
      assert.equal(receivedAllowed.length, 2);

      // 6. Live modify({ secretsRemove }) stops substitution so placeholder passes through un-substituted.
      await sb.modify({ secretsRemove: ["API_KEY"] });
      const rRemoved = await sb.shell(
        `wget -qO- --header="Authorization: Bearer $API_KEY" https://api.e2e.test:${allowedPort}/v4`,
      );
      assert.equal(rRemoved.code, 0, rRemoved.stderr());
      assert.equal(receivedAllowed.length, 3);
      assert.ok(receivedAllowed[2].includes(placeholder), "removed secret should no longer substitute");
      assert.ok(!receivedAllowed[2].includes("sk-v2-rotated-live"));
    } finally {
      if (sb) await sb.destroy().catch(() => {});
      dns.server.close();
      allowedServer.close();
      evilServer.close();
    }
  });

  it("drives msb.sandbox.modify({ secrets, secretsRemove }) over WebViewRuntimeHost JSON-RPC on a live VM", async () => {
    const cert = generateSelfSignedCert("rpc.e2e.test");
    const received = [];
    const server = tls.createServer({ key: cert.key, cert: cert.cert }, (sock) => {
      let req = "";
      sock.on("data", (d) => {
        req += d.toString("utf8");
        if (req.includes("\r\n\r\n")) {
          received.push(req);
          sock.end("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nOK");
        }
      });
    });
    const port = await listenOnLoopback(server);
    const dns = await startMockDnsServer({ "rpc.e2e.test": [ALLOWED_PUBLIC_IP] });

    // Route through a local HTTP CONNECT proxy so WebViewRuntimeHost's default direct Node
    // backend reaches our local loopback TLS test server without needing a custom net override.
    const connectProxy = net.createServer({ allowHalfOpen: true }, (client) => {
      let headerBuf = "";
      let bridged = false;
      client.on("data", (chunk) => {
        if (bridged) return;
        headerBuf += chunk.toString("utf8");
        const end = headerBuf.indexOf("\r\n\r\n");
        if (end < 0) return;
        const line = headerBuf.slice(0, headerBuf.indexOf("\r\n"));
        const target = line.split(" ")[1] ?? "";
        const targetPort = Number(target.split(":")[1]);
        const upstream = net.createConnection({ host: "127.0.0.1", port: targetPort });
        upstream.on("connect", () => {
          bridged = true;
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          const rem = headerBuf.slice(end + 4);
          if (rem.length > 0) upstream.write(rem);
          client.pipe(upstream);
          upstream.pipe(client);
        });
      });
    });
    const proxyPort = await listenOnLoopback(connectProxy);

    const toHostListeners = new Set();
    const pendingReplies = new Map();
    let reqSeq = 1;
    const host = new WebViewRuntimeHost({
      sendToNative(msg) {
        if (msg.dir === "sdk-reply") {
          const pending = pendingReplies.get(msg.id);
          if (pending) {
            pendingReplies.delete(msg.id);
            if (msg.error) pending.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
            else pending.resolve(msg.result);
          }
        }
      },
      onFromNative(handler) {
        toHostListeners.add(handler);
        return () => toHostListeners.delete(handler);
      },
    });

    const rpc = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = reqSeq++;
        pendingReplies.set(id, { resolve, reject });
        for (const fn of toHostListeners) fn({ id, method, params });
      });

    let sandboxId = null;
    try {
      const config = await Sandbox.builder("e2e-rpc-rotate")
        .image("alpine")
        .memory(MiB(128))
        .network((n) =>
          n
            .policy(NetworkPolicy.builder().defaultAllow())
            .dns((d) => d.nameservers([`127.0.0.1:${dns.port}`]).rebindProtection(true))
            .proxy((p) => p.httpConnect(`127.0.0.1:${proxyPort}`))
            .tls((t) => t.interceptedPorts([port]).verifyUpstream(false))
            .secret((s) =>
              s
                .env("RPC_TOKEN")
                .value("rpc-secret-v1")
                .allow("rpc.e2e.test"),
            ),
        )
        .replace()
        .build();

      const created = await rpc("msb.sandbox.create", {
        config,
        useNativeNet: false,
      });
      sandboxId = created.sandboxId;

      const decodeStdout = (res) =>
        typeof res.stdoutBase64 === "string"
          ? Buffer.from(res.stdoutBase64, "base64").toString("utf8")
          : String(res.stdout ?? "");

      // Also verifies HTTPS TLS MITM composed on top of an HTTP CONNECT proxy!
      const exec1 = await rpc("msb.exec.run", {
        sandboxId,
        cmd: "sh",
        args: ["-c", `wget -qO- --header="X-Tok: $RPC_TOKEN" https://rpc.e2e.test:${port}/1`],
      });
      assert.equal(exec1.code, 0, decodeStdout(exec1));
      assert.match(received[0], /X-Tok: rpc-secret-v1/);

      await rpc("msb.sandbox.modify", {
        sandboxId,
        secrets: [{ envVar: "RPC_TOKEN", value: "rpc-secret-v2" }],
      });
      const exec2 = await rpc("msb.exec.run", {
        sandboxId,
        cmd: "sh",
        args: ["-c", `wget -qO- --header="X-Tok: $RPC_TOKEN" https://rpc.e2e.test:${port}/2`],
      });
      assert.equal(exec2.code, 0, decodeStdout(exec2));
      assert.match(received[1], /X-Tok: rpc-secret-v2/);

      await rpc("msb.sandbox.modify", {
        sandboxId,
        secrets: [{ envVar: "RPC_TOKEN", allowedHosts: ["other.e2e.test"] }],
      });
      const exec3 = await rpc("msb.exec.run", {
        sandboxId,
        cmd: "sh",
        args: ["-c", `wget -S -O - --header="X-Tok: $RPC_TOKEN" https://rpc.e2e.test:${port}/3 2>&1 || true`],
      });
      assert.match(decodeStdout(exec3), /403 Forbidden/);
      assert.equal(received.length, 2);

      await rpc("msb.sandbox.modify", { sandboxId, secretsRemove: ["RPC_TOKEN"] });
      const exec4 = await rpc("msb.exec.run", {
        sandboxId,
        cmd: "sh",
        args: ["-c", `wget -qO- --header="X-Tok: $RPC_TOKEN" https://rpc.e2e.test:${port}/4`],
      });
      assert.equal(exec4.code, 0, decodeStdout(exec4));
      assert.equal(received.length, 3);
      assert.ok(!received[2].includes("rpc-secret-v2"));
    } finally {
      if (sandboxId) await rpc("msb.sandbox.destroy", { sandboxId }).catch(() => {});
      host.close();
      connectProxy.close();
      dns.server.close();
      server.close();
    }
  });

  it("enforces pinned dns.nameservers with DNS rebind stripping, authenticated SOCKS5 TCP+UDP proxies, maxTcpConnections, and rateLimiter from inside a real booted VM", async () => {
    // 1. Pinned DNS with rebind protection: returns [127.0.0.1, 93.184.216.34]; guest must see ONLY 93.184.216.34!
    const dns = await startMockDnsServer({
      "rebind.e2e.test": ["127.0.0.1", "93.184.216.34"],
    });

    // 2. Local HTTP upstream for SOCKS5 TCP proxy test.
    const httpUpstream = net.createServer((sock) => {
      let req = "";
      sock.on("data", (d) => {
        req += d.toString("utf8");
        if (req.includes("\r\n\r\n")) {
          sock.end("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\nproxied-ok");
        }
      });
    });
    const httpPort = await listenOnLoopback(httpUpstream);

    // 3. Local UDP echo server + SOCKS5 TCP/UDP proxy (maps TARGET_PUBLIC_IP -> 127.0.0.1).
    const udpEcho = dgram.createSocket("udp4");
    let udpEchoCount = 0;
    udpEcho.on("message", (msg, rinfo) => {
      udpEchoCount += 1;
      udpEcho.send(Buffer.concat([Buffer.from("udp-ok:"), msg]), rinfo.port, rinfo.address);
    });
    const udpEchoPort = await bindUdpOnLoopback(udpEcho);

    const socksUdpRelay = dgram.createSocket("udp4");
    socksUdpRelay.on("message", (msg, rinfo) => {
      const dstIp = `${msg[4]}.${msg[5]}.${msg[6]}.${msg[7]}`;
      const dstPort = msg.readUInt16BE(8);
      const payload = msg.subarray(10);
      const realHost = dstIp === TARGET_PUBLIC_IP ? "127.0.0.1" : dstIp;
      const fwd = dgram.createSocket("udp4");
      fwd.once("message", (reply) => {
        const hdr = Buffer.from([
          0, 0, 0, 1,
          ...dstIp.split(".").map(Number),
          (dstPort >> 8) & 0xff,
          dstPort & 0xff,
        ]);
        socksUdpRelay.send(Buffer.concat([hdr, reply]), rinfo.port, rinfo.address);
        fwd.close();
      });
      fwd.send(payload, dstPort, realHost);
    });
    const socksRelayPort = await bindUdpOnLoopback(socksUdpRelay);

    let socksSawConnect = false;
    let socksSawUdpAssociate = false;
    const socksProxy = net.createServer({ allowHalfOpen: true }, (client) => {
      let stage = "greeting";
      let buf = Buffer.alloc(0);
      client.on("data", (chunk) => {
        if (stage === "relay") return;
        buf = Buffer.concat([buf, chunk]);
        if (stage === "greeting" && buf.length >= 2) {
          const n = buf[1];
          if (buf.length < 2 + n) return;
          buf = buf.subarray(2 + n);
          stage = "auth";
          client.write(Buffer.from([0x05, 0x02]));
        }
        if (stage === "auth" && buf.length >= 2) {
          const ulen = buf[1];
          if (buf.length < 3 + ulen) return;
          const plen = buf[2 + ulen];
          if (buf.length < 3 + ulen + plen) return;
          buf = buf.subarray(3 + ulen + plen);
          stage = "cmd";
          client.write(Buffer.from([0x01, 0x00]));
        }
        if (stage === "cmd" && buf.length >= 10) {
          const cmd = buf[1];
          const ip = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
          const port = buf.readUInt16BE(8);
          const rem = buf.subarray(10);
          if (cmd === 0x01) {
            socksSawConnect = true;
            stage = "relay";
            const target = net.createConnection({
              host: ip === TARGET_PUBLIC_IP ? "127.0.0.1" : ip,
              port,
            });
            target.on("connect", () => {
              client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
              if (rem.length > 0) target.write(rem);
              client.pipe(target);
              target.pipe(client);
            });
          } else if (cmd === 0x03) {
            socksSawUdpAssociate = true;
            stage = "udp";
            client.write(
              Buffer.from([
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                (socksRelayPort >> 8) & 0xff,
                socksRelayPort & 0xff,
              ]),
            );
          }
        }
      });
    });
    const socksPort = await listenOnLoopback(socksProxy);

    let sbDns = null;
    let sbProxy = null;
    let sbLimits = null;
    const prevSocksPass = process.env.E2E_SOCKS_PASS;
    process.env.E2E_SOCKS_PASS = "s5pass";

    try {
      // A. Pinned DNS + rebind stripping inside guest VM
      sbDns = await Sandbox.builder("e2e-pinned-dns")
        .image("alpine")
        .memory(MiB(128))
        .network((n) =>
          n
            .policy(
              NetworkPolicy.builder()
                .defaultDeny()
                .egress((r) => r.tcp().port(443).allowDomain("rebind.e2e.test")),
            )
            .dns((d) => d.nameservers([`127.0.0.1:${dns.port}`]).rebindProtection(true)),
        )
        .replace()
        .create();

      const dnsOut = await sbDns.shell("getent hosts rebind.e2e.test");
      assert.equal(dnsOut.code, 0, dnsOut.stderr());
      assert.match(dnsOut.stdout(), /93\.184\.216\.34/);
      assert.doesNotMatch(dnsOut.stdout(), /127\.0\.0\.1/);
      assert.ok(dns.queries.some((q) => q.qname === "rebind.e2e.test"));
      await sbDns.destroy();
      sbDns = null;

      // B. Authenticated SOCKS5 TCP + UDP relay from inside guest VM
      sbProxy = await Sandbox.builder("e2e-socks5-vm")
        .image("alpine")
        .memory(MiB(128))
        .network((n) =>
          n
            .policy(NetworkPolicy.builder().defaultAllow())
            .proxy((p) =>
              p.socks5(`127.0.0.1:${socksPort}`).credentials("guest", { kind: "env", var: "E2E_SOCKS_PASS" }),
            ),
        )
        .replace()
        .create();

      const tcpOut = await sbProxy.shell(`wget -qO- http://${TARGET_PUBLIC_IP}:${httpPort}/test`);
      assert.equal(tcpOut.code, 0, tcpOut.stderr());
      assert.equal(tcpOut.stdout(), "proxied-ok");
      assert.equal(socksSawConnect, true);

      const udpOut = await sbProxy.shell(
        `printf "hi-from-vm" | nc -u -w 1 ${TARGET_PUBLIC_IP} ${udpEchoPort}`,
      );
      assert.equal(udpOut.stdout(), "udp-ok:hi-from-vm");
      assert.equal(socksSawUdpAssociate, true);
      await sbProxy.destroy();
      sbProxy = null;

      // C. Rate limiter + connection cap from inside guest VM
      udpEchoCount = 0;
      sbLimits = await Sandbox.builder("e2e-limits-vm")
        .image("alpine")
        .memory(MiB(128))
        .network((n) =>
          n
            .backend(createLoopbackRemappedNet(new Set([TARGET_PUBLIC_IP])))
            .policy(NetworkPolicy.builder().defaultAllow())
            .maxTcpConnections(1)
            .rateLimiter((r) => r.egress((b) => b.ops(2, 60_000))),
        )
        .replace()
        .create();

      // Send 5 separate UDP datagrams from inside the guest; egress 2-op/60s bucket must pass at most 2!
      await sbLimits.shell(
        `for i in 1 2 3 4 5; do printf "p$i" | nc -u -w 1 ${TARGET_PUBLIC_IP} ${udpEchoPort} >/dev/null 2>&1 || true; done`,
      );
      assert.equal(udpEchoCount, 2, `expected rateLimiter to cap guest UDP to 2 ops, saw ${udpEchoCount}`);
    } finally {
      if (prevSocksPass === undefined) delete process.env.E2E_SOCKS_PASS;
      else process.env.E2E_SOCKS_PASS = prevSocksPass;
      if (sbLimits) await sbLimits.destroy().catch(() => {});
      if (sbProxy) await sbProxy.destroy().catch(() => {});
      if (sbDns) await sbDns.destroy().catch(() => {});
      socksProxy.close();
      socksUdpRelay.close();
      udpEcho.close();
      httpUpstream.close();
      dns.server.close();
    }
  });
});

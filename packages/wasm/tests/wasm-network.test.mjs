import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";
import tls from "node:tls";
import { describe, it } from "node:test";

import {
  NetworkBuilder,
  NetworkPolicy,
  createWasmNetworkSession,
  wrapNetBackendWithWasmNetwork,
} from "../dist/index.js";
import "../dist/node.js";

function createTcpNetBackend(lookupMap = {}) {
  return {
    async lookup(name) {
      return lookupMap[name] ?? [];
    },
    connect({ host, port }, events) {
      const socket = net.createConnection({ host, port });
      let closed = false;
      const done = (err) => {
        if (closed) return;
        closed = true;
        events.onClose(err);
      };
      socket.on("connect", () => events.onConnect());
      socket.on("data", (buf) => events.onData(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)));
      socket.on("end", () => events.onEnd());
      socket.on("drain", () => events.onDrain());
      socket.on("error", (err) => done(err));
      socket.on("close", () => done(null));
      return {
        get buffered() {
          return socket.writableLength;
        },
        write(data) {
          socket.write(data);
        },
        end() {
          socket.end();
        },
        pause() {
          socket.pause();
        },
        resume() {
          socket.resume();
        },
        destroy() {
          socket.destroy();
        },
      };
    },
    udp({ host, port }, events) {
      const sock = dgram.createSocket("udp4");
      let closed = false;
      const finish = (err) => {
        if (closed) return;
        closed = true;
        try {
          sock.close();
        } catch {
          // already closed
        }
        events.onClose(err);
      };
      sock.on("message", (msg) => {
        events.onMessage(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
      });
      sock.on("error", (err) => finish(err));
      return {
        send(data) {
          if (closed) return;
          sock.send(Buffer.from(data), port, host);
        },
        close() {
          finish(null);
        },
      };
    },
  };
}

function generateSignedLeafCert(commonName) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "msb-tls-test-"));
  const caKeyPath = path.join(dir, "ca.key.pem");
  const caCertPath = path.join(dir, "ca.cert.pem");
  const leafKeyPath = path.join(dir, "leaf.key.pem");
  const leafCsrPath = path.join(dir, "leaf.csr.pem");
  const leafCertPath = path.join(dir, "leaf.cert.pem");
  const extPath = path.join(dir, "leaf.ext");
  try {
    // LibreSSL can default to SHA-1 and explicit curve parameters. Use
    // SHA-256 and a named curve that both Node and the Wasm verifier accept.
    const keyOptions = [
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-pkeyopt",
      "ec_param_enc:named_curve",
    ];

    // 1. Ephemeral test CA (CA:TRUE)
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-sha256",
        ...keyOptions,
        "-keyout",
        caKeyPath,
        "-out",
        caCertPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        `/CN=${commonName} Test CA`,
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
      ],
      { stdio: "ignore" },
    );
    // 2. End-entity leaf cert (CA:FALSE) signed by the test CA
    execFileSync(
      "openssl",
      [
        "req",
        "-new",
        ...keyOptions,
        "-keyout",
        leafKeyPath,
        "-out",
        leafCsrPath,
        "-nodes",
        "-subj",
        `/CN=${commonName}`,
      ],
      { stdio: "ignore" },
    );
    fs.writeFileSync(
      extPath,
      `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${commonName}\n`,
    );
    execFileSync(
      "openssl",
      [
        "x509",
        "-sha256",
        "-req",
        "-in",
        leafCsrPath,
        "-CA",
        caCertPath,
        "-CAkey",
        caKeyPath,
        "-CAcreateserial",
        "-out",
        leafCertPath,
        "-days",
        "1",
        "-extfile",
        extPath,
      ],
      { stdio: "ignore" },
    );
    return {
      caCert: fs.readFileSync(caCertPath, "utf8"),
      key: fs.readFileSync(leafKeyPath, "utf8"),
      cert: fs.readFileSync(leafCertPath, "utf8"),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runHttpsExchange(backend, target, servername, caCertPem, requestText) {
  return new Promise((resolve, reject) => {
    let conn = null;
    let receivedEnd = false;
    const rawDuplex = new Duplex({
      read() {},
      write(chunk, _enc, cb) {
        conn?.write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
        cb();
      },
      final(cb) {
        conn?.end();
        cb();
      },
      destroy(err, cb) {
        conn?.destroy();
        cb(err);
      },
    });

    const startTls = () => {
      const chunks = [];
      const tlsSock = tls.connect({
        socket: rawDuplex,
        servername,
        ca: caCertPem,
        rejectUnauthorized: true,
      });
      tlsSock.on("secureConnect", () => {
        tlsSock.write(requestText);
        tlsSock.end();
      });
      tlsSock.on("data", (d) => chunks.push(d));
      tlsSock.on("end", () => {
        resolve(Buffer.concat(chunks).toString("utf8"));
      });
      tlsSock.on("error", (err) => {
        if (chunks.length > 0) {
          resolve(Buffer.concat(chunks).toString("utf8"));
        } else {
          reject(err);
        }
      });
    };

    conn = backend.connect(target, {
      onConnect() {
        startTls();
      },
      onData(data) {
        rawDuplex.push(Buffer.from(data));
      },
      onEnd() {
        receivedEnd = true;
        rawDuplex.push(null);
      },
      onDrain() {},
      onClose(err) {
        // A policy denial sends a TLS response and EOF before reporting the
        // close reason. Destroying the stream here can discard the 403 on Node 24.
        if (receivedEnd) return;
        if (err) rawDuplex.destroy(err);
        else rawDuplex.push(null);
      },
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

function runTcpExchange(backend, target, requestText) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let connected = false;
    const conn = backend.connect(target, {
      onConnect() {
        connected = true;
        conn.write(new TextEncoder().encode(requestText));
        conn.end();
      },
      onData(data) {
        chunks.push(Buffer.from(data));
      },
      onEnd() {},
      onDrain() {},
      onClose(err) {
        if (err && chunks.length === 0) {
          reject(err);
        } else {
          resolve({
            connected,
            body: Buffer.concat(chunks).toString("utf8"),
            error: err,
          });
        }
      },
    });
  });
}

function listenOnLoopback(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

describe("Rust crates/network (core) in Wasm (WasmNetworkSession)", () => {
  it("tunnels live TCP traffic through an authenticated HTTP CONNECT proxy", async () => {
    const upstream = net.createServer((sock) => {
      let req = "";
      sock.on("data", (d) => {
        req += d.toString("utf8");
        if (req.includes("\r\n\r\n")) {
          sock.end("HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nvia-http-connect");
        }
      });
    });
    const upstreamPort = await listenOnLoopback(upstream);

    let sawProxyAuth = "";
    let sawConnectTarget = "";
    const proxyServer = net.createServer({ allowHalfOpen: true }, (client) => {
      let headerBuf = "";
      let bridged = false;
      client.on("data", (chunk) => {
        if (bridged) return;
        headerBuf += chunk.toString("utf8");
        const end = headerBuf.indexOf("\r\n\r\n");
        if (end < 0) return;

        const headerText = headerBuf.slice(0, end);
        const lines = headerText.split("\r\n");
        sawConnectTarget = lines[0].split(" ")[1] ?? "";
        const authLine = lines.find((l) => l.toLowerCase().startsWith("proxy-authorization:"));
        sawProxyAuth = authLine ?? "";

        const [targetHost, targetPortStr] = sawConnectTarget.split(":");
        const targetSock = net.createConnection({
          host: targetHost,
          port: Number(targetPortStr),
        });
        targetSock.on("connect", () => {
          bridged = true;
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          const remainder = headerBuf.slice(end + 4);
          if (remainder.length > 0) targetSock.write(remainder);
          client.pipe(targetSock);
          targetSock.pipe(client);
        });
      });
    });
    const proxyPort = await listenOnLoopback(proxyServer);

    try {
      const netCfg = new NetworkBuilder()
        .policy(NetworkPolicy.builder().defaultAllow())
        .proxy((p) =>
          p.httpConnect(`127.0.0.1:${proxyPort}`).credentials("alice", { kind: "env", var: "PROXY_PASS" }),
        )
        .build();

      const session = await createWasmNetworkSession(netCfg, { PROXY_PASS: "s3cr3t!" });
      const backend = wrapNetBackendWithWasmNetwork(createTcpNetBackend(), session);
      try {
        const res = await runTcpExchange(
          backend,
          { host: "127.0.0.1", port: upstreamPort },
          "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert.equal(res.connected, true);
        assert.match(res.body, /via-http-connect/);
        assert.equal(sawConnectTarget, `127.0.0.1:${upstreamPort}`);
        assert.equal(
          sawProxyAuth,
          `Proxy-Authorization: Basic ${Buffer.from("alice:s3cr3t!").toString("base64")}`,
        );
      } finally {
        backend.close?.();
      }
    } finally {
      proxyServer.close();
      upstream.close();
    }
  });

  it("tunnels live TCP traffic through an authenticated SOCKS5 proxy", async () => {
    const upstream = net.createServer((sock) => {
      sock.once("data", () => {
        sock.end("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nvia-socks5");
      });
    });
    const upstreamPort = await listenOnLoopback(upstream);

    let authedUser = "";
    const socksServer = net.createServer({ allowHalfOpen: true }, (client) => {
      let stage = "greeting";
      let buf = Buffer.alloc(0);
      client.on("data", (chunk) => {
        if (stage === "relay") return;
        buf = Buffer.concat([buf, chunk]);

        if (stage === "greeting" && buf.length >= 2) {
          const nmethods = buf[1];
          if (buf.length < 2 + nmethods) return;
          buf = buf.subarray(2 + nmethods);
          stage = "auth";
          client.write(Buffer.from([0x05, 0x02])); // select user/pass auth
        }
        if (stage === "auth" && buf.length >= 2) {
          const ulen = buf[1];
          if (buf.length < 3 + ulen) return;
          const plen = buf[2 + ulen];
          if (buf.length < 3 + ulen + plen) return;
          authedUser = buf.subarray(2, 2 + ulen).toString("utf8");
          const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString("utf8");
          buf = buf.subarray(3 + ulen + plen);
          if (authedUser !== "bob" || pass !== "tok123") {
            client.end(Buffer.from([0x01, 0x01]));
            return;
          }
          stage = "connect";
          client.write(Buffer.from([0x01, 0x00]));
        }
        if (stage === "connect" && buf.length >= 10) {
          assert.equal(buf[0], 0x05);
          assert.equal(buf[1], 0x01); // CONNECT
          assert.equal(buf[3], 0x01); // IPv4
          const ip = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
          const port = buf.readUInt16BE(8);
          const remainder = buf.subarray(10);
          stage = "relay";
          const targetSock = net.createConnection({ host: ip, port });
          targetSock.on("connect", () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (remainder.length > 0) targetSock.write(remainder);
            client.pipe(targetSock);
            targetSock.pipe(client);
          });
        }
      });
    });
    const socksPort = await listenOnLoopback(socksServer);

    try {
      const netCfg = new NetworkBuilder()
        .policy(NetworkPolicy.builder().defaultAllow())
        .proxy((p) =>
          p.socks5(`127.0.0.1:${socksPort}`).credentials("bob", { kind: "env", var: "SOCKS_PASS" }),
        )
        .build();

      const session = await createWasmNetworkSession(netCfg, { SOCKS_PASS: "tok123" });
      const backend = wrapNetBackendWithWasmNetwork(createTcpNetBackend(), session);
      try {
        const res = await runTcpExchange(
          backend,
          { host: "127.0.0.1", port: upstreamPort },
          "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert.equal(authedUser, "bob");
        assert.match(res.body, /via-socks5/);
      } finally {
        backend.close?.();
      }
    } finally {
      socksServer.close();
      upstream.close();
    }
  });

  it("enforces DNS rebind protection, HTTP 403 deny synthesis, synthetic Wisp handles, and SecretsHandler substitution/blocking", async () => {
    const receivedRequests = [];
    const upstream = net.createServer((sock) => {
      let data = "";
      sock.on("data", (chunk) => {
        data += chunk.toString("utf8");
        if (data.includes("\r\n\r\n")) {
          receivedRequests.push(data);
          sock.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        }
      });
    });
    const upstreamPort = await listenOnLoopback(upstream);

    try {
      let terminated = false;
      const netCfg = new NetworkBuilder()
        .policy(
          NetworkPolicy.builder()
            .defaultDeny()
            .egress((r) => r.tcp().port(upstreamPort).allowDomain("api.allowed.test"))
            .egress((r) => r.tcp().port(upstreamPort).allow((d) => d.ip("127.0.0.1"))),
        )
        .dns((d) => d.rebindProtection(true))
        .http((h) => h.denyResponse(true).denyResponseFormat("json"))
        .secret((s) =>
          s
            .env("API_KEY")
            .value("sk-real-wasm-secret")
            .allow("api.allowed.test")
            .requireTlsIdentity(false)
            .violationAction("block-and-terminate"),
        )
        .build();

      const session = await createWasmNetworkSession(netCfg);
      const placeholder = session.guestSecretEnv()[0]?.value;
      assert.ok(placeholder && placeholder !== "sk-real-wasm-secret");

      // 1. DNS rebinding protection strips 127.0.0.1 & 169.254.169.254 while keeping public IPs.
      const rebindBackend = wrapNetBackendWithWasmNetwork(
        createTcpNetBackend({
          "api.allowed.test": ["127.0.0.1", "169.254.169.254", "93.184.216.34"],
          "blocked.evil.test": ["93.184.216.34"],
        }),
        session,
        {
          onTerminate() {
            terminated = true;
          },
        },
      );
      try {
        assert.deepEqual(await rebindBackend.lookup("api.allowed.test"), ["93.184.216.34"]);
        assert.deepEqual(await rebindBackend.lookup("blocked.evil.test"), []);

        // 2. Denied HTTP/1.1 request receives Rust-rendered 403 JSON deny response.
        const deniedRes = await runTcpExchange(
          rebindBackend,
          { host: "blocked.evil.test", port: 80 },
          "GET / HTTP/1.1\r\nHost: blocked.evil.test\r\n\r\n",
        );
        assert.match(deniedRes.body, /^HTTP\/1\.1 403 Forbidden/);
        assert.match(deniedRes.body, /blocked\.evil\.test/);

        // 3. Secret leak to an unauthorized host (127.0.0.1 allowed by policy, NOT by secret)
        //    is blocked by Rust SecretsHandler, returns 403 JSON, and triggers onTerminate.
        const leakRes = await runTcpExchange(
          rebindBackend,
          { host: "127.0.0.1", port: upstreamPort },
          `GET /leak HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${placeholder}\r\n\r\n`,
        );
        assert.match(leakRes.body, /^HTTP\/1\.1 403 Forbidden/);
        assert.equal(terminated, true);
        assert.equal(receivedRequests.length, 0, "leaked secret must never reach upstream");
      } finally {
        rebindBackend.close?.();
      }

      // 4. Synthetic Wisp placeholder IP (198.18.0.1 -> api.allowed.test) substitutes secret for allowed host!
      const session2 = await createWasmNetworkSession(netCfg);
      const ph2 = session2.guestSecretEnv()[0].value;
      const wispLikeInner = {
        async lookup(name) {
          return name === "api.allowed.test" ? ["198.18.0.1"] : ["198.18.0.2"];
        },
        connect({ host, port }, events) {
          assert.equal(host, "198.18.0.1");
          return createTcpNetBackend().connect({ host: "127.0.0.1", port }, events);
        },
      };
      const wispWrapped = wrapNetBackendWithWasmNetwork(wispLikeInner, session2, {
        syntheticWispIps: true,
      });
      try {
        assert.deepEqual(await wispWrapped.lookup("api.allowed.test"), ["198.18.0.1"]);
        assert.deepEqual(await wispWrapped.lookup("blocked.evil.test"), []);

        const okRes = await runTcpExchange(
          wispWrapped,
          { host: "198.18.0.1", port: upstreamPort },
          `GET /ok HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer ${ph2}\r\n\r\n`,
        );
        assert.match(okRes.body, /OK/);
        assert.equal(receivedRequests.length, 1);
        assert.match(receivedRequests[0], /Authorization: Bearer sk-real-wasm-secret/);
        assert.ok(!receivedRequests[0].includes(ph2));
      } finally {
        wispWrapped.close?.();
      }
    } finally {
      upstream.close();
    }
  });

  it("runs pure-Rust browser TLS MITM with CA verification, HTTPS secret injection, 403 block, and live secret rotation", async () => {
    const allowedCert = generateSignedLeafCert("api.allowed.test");
    const evilCert = generateSignedLeafCert("evil.blocked.test");

    const receivedAllowed = [];
    const allowedServer = tls.createServer(
      { key: allowedCert.key, cert: allowedCert.cert },
      (sock) => {
        let req = "";
        sock.on("data", (d) => {
          req += d.toString("utf8");
          if (req.includes("\r\n\r\n")) {
            receivedAllowed.push(req);
            sock.end("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhttps-ok!!");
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

    try {
      const netCfg = new NetworkBuilder()
        .policy(NetworkPolicy.builder().defaultAllow())
        .tls((t) => t.interceptedPorts([allowedPort, evilPort]).verifyUpstream(true))
        .secret((s) =>
          s
            .env("OPENAI_API_KEY")
            .value("sk-initial-tls-secret")
            .allow("api.allowed.test"),
        )
        .build();

      // Provide the test servers' CAs as trusted upstream CAs for strict TLS verification.
      const session = await createWasmNetworkSession({
        ...netCfg,
        tls: {
          ...netCfg.tls,
          upstreamCaPems: [allowedCert.caCert, evilCert.caCert],
        },
      });
      const caCertPem = session.caCertPem();
      assert.ok(caCertPem && caCertPem.includes("BEGIN CERTIFICATE"), "ephemeral MITM CA must be generated");

      const placeholder = session.guestSecretEnv()[0]?.value;
      assert.ok(placeholder && placeholder !== "sk-initial-tls-secret");

      const fakeWisp = {
        async lookup(name) {
          if (name === "api.allowed.test") return ["198.18.0.10"];
          if (name === "evil.blocked.test") return ["198.18.0.11"];
          return [];
        },
        connect({ host, port }, events) {
          return createTcpNetBackend().connect({ host: "127.0.0.1", port }, events);
        },
        udp: createTcpNetBackend().udp,
      };
      const backend = wrapNetBackendWithWasmNetwork(fakeWisp, session, { syntheticWispIps: true });

      try {
        assert.deepEqual(await backend.lookup("api.allowed.test"), ["198.18.0.10"]);
        assert.deepEqual(await backend.lookup("evil.blocked.test"), ["198.18.0.11"]);

        // 1. QUIC (UDP on intercepted TLS port) is automatically blocked so clients use TCP TLS.
        const quicErr = await new Promise((resolve) => {
          backend.udp({ host: "198.18.0.10", port: allowedPort }, {
            onMessage() {},
            onClose(err) {
              resolve(err);
            },
          });
        });
        assert.ok(quicErr instanceof Error, "QUIC on intercepted TLS port should be blocked");

        // 2. Allowed HTTPS host undergoes TLS 1.3 MITM and receives substituted real secret!
        const res1 = await runHttpsExchange(
          backend,
          { host: "198.18.0.10", port: allowedPort },
          "api.allowed.test",
          caCertPem,
          `GET /v1/chat HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer ${placeholder}\r\n\r\n`,
        );
        assert.match(res1, /https-ok!!/);
        assert.equal(receivedAllowed.length, 1);
        assert.match(receivedAllowed[0], /Authorization: Bearer sk-initial-tls-secret/);
        assert.ok(!receivedAllowed[0].includes(placeholder));

        // 3. Unauthorized HTTPS host is blocked INSIDE TLS with 403 and never sees the secret!
        const evilRes = await runHttpsExchange(
          backend,
          { host: "198.18.0.11", port: evilPort },
          "evil.blocked.test",
          caCertPem,
          `GET /steal HTTP/1.1\r\nHost: evil.blocked.test\r\nAuthorization: Bearer ${placeholder}\r\n\r\n`,
        );
        assert.match(evilRes, /^HTTP\/1\.1 403 Forbidden/);
        assert.equal(receivedEvil.length, 0, "leaked secret must never reach unauthorized HTTPS upstream");

        // 4. Live secret rotation updates future HTTPS requests with zero restart!
        session.rotateSecret("OPENAI_API_KEY", "sk-rotated-v2-secret");
        const res2 = await runHttpsExchange(
          backend,
          { host: "198.18.0.10", port: allowedPort },
          "api.allowed.test",
          caCertPem,
          `GET /v1/models HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer ${placeholder}\r\n\r\n`,
        );
        assert.match(res2, /https-ok!!/);
        assert.equal(receivedAllowed.length, 2);
        assert.match(receivedAllowed[1], /Authorization: Bearer sk-rotated-v2-secret/);

        // 5. Updating allowed hosts to exclude api.allowed.test immediately blocks it!
        session.setSecretAllowedHosts("OPENAI_API_KEY", ["other.allowed.test"]);
        const res3 = await runHttpsExchange(
          backend,
          { host: "198.18.0.10", port: allowedPort },
          "api.allowed.test",
          caCertPem,
          `GET /v1/denied HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer ${placeholder}\r\n\r\n`,
        );
        assert.match(res3, /^HTTP\/1\.1 403 Forbidden/);
        assert.equal(receivedAllowed.length, 2);
      } finally {
        backend.close?.();
      }
    } finally {
      allowedServer.close();
      evilServer.close();
    }
  });

  it("resolves pinned dns.nameservers over UDP and applies Rust DNS rebinding protection", async () => {
    let queriesReceived = 0;
    const dnsServer = dgram.createSocket("udp4");
    dnsServer.on("message", (msg, rinfo) => {
      queriesReceived += 1;
      // Copy header + question and answer A queries with [127.0.0.1, 93.184.216.34].
      const qtype = msg.readUInt16BE(msg.length - 4);
      const header = Buffer.from(msg.subarray(0, 12));
      header[2] = 0x81; // QR=1, RD=1
      header[3] = 0x80; // RA=1, NOERROR
      const question = msg.subarray(12);

      if (qtype === 1) {
        header.writeUInt16BE(2, 6); // ANCOUNT=2
        const ans1 = Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        const ans2 = Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        dnsServer.send(Buffer.concat([header, question, ans1, ans2]), rinfo.port, rinfo.address);
      } else {
        header.writeUInt16BE(0, 6); // ANCOUNT=0 for AAAA
        dnsServer.send(Buffer.concat([header, question]), rinfo.port, rinfo.address);
      }
    });
    const dnsPort = await bindUdpOnLoopback(dnsServer);

    try {
      const netCfg = new NetworkBuilder()
        .policy(
          NetworkPolicy.builder()
            .defaultDeny()
            .egress((r) => r.tcp().port(443).allowDomain("api.pinned.test")),
        )
        .dns((d) => d.nameservers([`127.0.0.1:${dnsPort}`]).rebindProtection(true).queryTimeoutMs(1500))
        .build();

      const session = await createWasmNetworkSession(netCfg);
      const backend = wrapNetBackendWithWasmNetwork(createTcpNetBackend(), session);
      try {
        const ips = await backend.lookup("api.pinned.test");
        assert.ok(queriesReceived >= 1, "must query pinned UDP nameserver");
        assert.deepEqual(ips, ["93.184.216.34"], "rebind protection must strip 127.0.0.1");
        assert.deepEqual(await backend.lookup("blocked.pinned.test"), []);
      } finally {
        backend.close?.();
      }
    } finally {
      dnsServer.close();
    }
  });

  it("relays live UDP datagrams through SOCKS5 UDP ASSOCIATE with RFC 1928 framing", async () => {
    // 1. Target UDP echo server.
    const echoServer = dgram.createSocket("udp4");
    echoServer.on("message", (msg, rinfo) => {
      echoServer.send(Buffer.concat([Buffer.from("echo:"), msg]), rinfo.port, rinfo.address);
    });
    const echoPort = await bindUdpOnLoopback(echoServer);

    // 2. Local SOCKS5 UDP relay socket.
    const relaySock = dgram.createSocket("udp4");
    let relaySawClientPort = 0;
    relaySock.on("message", (msg, rinfo) => {
      // Unwrap client RFC 1928 IPv4 header and forward to echoServer; re-wrap reply.
      assert.equal(msg[0], 0x00);
      assert.equal(msg[1], 0x00);
      assert.equal(msg[2], 0x00);
      assert.equal(msg[3], 0x01); // IPv4
      const dstIp = `${msg[4]}.${msg[5]}.${msg[6]}.${msg[7]}`;
      const dstPort = msg.readUInt16BE(8);
      const payload = msg.subarray(10);
      relaySawClientPort = rinfo.port;

      const forwarder = dgram.createSocket("udp4");
      forwarder.once("message", (reply) => {
        const header = Buffer.from([
          0x00,
          0x00,
          0x00,
          0x01,
          ...dstIp.split(".").map(Number),
          (dstPort >> 8) & 0xff,
          dstPort & 0xff,
        ]);
        relaySock.send(Buffer.concat([header, reply]), rinfo.port, rinfo.address);
        forwarder.close();
      });
      forwarder.send(payload, dstPort, dstIp);
    });
    const relayPort = await bindUdpOnLoopback(relaySock);

    // 3. Local SOCKS5 TCP control server accepting auth + CMD=0x03 UDP ASSOCIATE.
    const socksServer = net.createServer((client) => {
      let stage = "greeting";
      let buf = Buffer.alloc(0);
      client.on("data", (chunk) => {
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
          stage = "associate";
          client.write(Buffer.from([0x01, 0x00]));
        }
        if (stage === "associate" && buf.length >= 10) {
          assert.equal(buf[0], 0x05);
          assert.equal(buf[1], 0x03); // UDP ASSOCIATE
          buf = buf.subarray(10);
          stage = "done";
          client.write(
            Buffer.from([
              0x05,
              0x00,
              0x00,
              0x01,
              127,
              0,
              0,
              1,
              (relayPort >> 8) & 0xff,
              relayPort & 0xff,
            ]),
          );
        }
      });
    });
    const socksPort = await listenOnLoopback(socksServer);

    try {
      const netCfg = new NetworkBuilder()
        .policy(NetworkPolicy.builder().defaultAllow())
        .proxy((p) =>
          p.socks5(`127.0.0.1:${socksPort}`).credentials("udpuser", { kind: "env", var: "UDP_PASS" }),
        )
        .build();

      const session = await createWasmNetworkSession(netCfg, { UDP_PASS: "udppass" });
      const backend = wrapNetBackendWithWasmNetwork(createTcpNetBackend(), session);
      try {
        const replyText = await new Promise((resolve, reject) => {
          const handle = backend.udp(
            { host: "127.0.0.1", port: echoPort },
            {
              onMessage(packet) {
                handle.close();
                resolve(Buffer.from(packet).toString("utf8"));
              },
              onClose(err) {
                if (err) reject(err);
              },
            },
          );
          handle.send(new TextEncoder().encode("hello-socks5-udp"));
        });
        assert.equal(replyText, "echo:hello-socks5-udp");
        assert.ok(relaySawClientPort > 0);
      } finally {
        backend.close?.();
      }
    } finally {
      socksServer.close();
      relaySock.close();
      echoServer.close();
    }
  });

  it("enforces maxTcpConnections and token-bucket rateLimiter", async () => {
    const heldSockets = [];
    const server = net.createServer((sock) => {
      heldSockets.push(sock);
    });
    const port = await listenOnLoopback(server);

    const udpEcho = dgram.createSocket("udp4");
    let udpPacketsSeen = 0;
    udpEcho.on("message", (msg, rinfo) => {
      udpPacketsSeen += 1;
      udpEcho.send(msg, rinfo.port, rinfo.address);
    });
    const udpPort = await bindUdpOnLoopback(udpEcho);

    try {
      const netCfg = new NetworkBuilder()
        .policy(NetworkPolicy.builder().defaultAllow())
        .maxTcpConnections(1)
        .rateLimiter((r) =>
          r.egress((b) => b.ops(2, 60_000)),
        )
        .build();

      const session = await createWasmNetworkSession(netCfg);
      const backend = wrapNetBackendWithWasmNetwork(createTcpNetBackend(), session);
      try {
        // 1. Hold 1st TCP connection open; 2nd concurrent TCP connection must be rejected!
        const firstConn = await new Promise((resolve, reject) => {
          const c = backend.connect({ host: "127.0.0.1", port }, {
            onConnect() {
              resolve(c);
            },
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose(err) {
              if (err) reject(err);
            },
          });
        });

        const secondErr = await new Promise((resolve) => {
          backend.connect({ host: "127.0.0.1", port }, {
            onConnect() {
              resolve(null);
            },
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose(err) {
              resolve(err);
            },
          });
        });
        assert.ok(secondErr instanceof Error, "2nd concurrent TCP connection should fail cap");
        assert.match(secondErr.message, /connection limit/i);

        // Closing 1st releases the slot so a new connection succeeds.
        firstConn.destroy();
        await new Promise((r) => setTimeout(r, 20));
        const thirdConn = await new Promise((resolve, reject) => {
          const c = backend.connect({ host: "127.0.0.1", port }, {
            onConnect() {
              resolve(c);
            },
            onData() {},
            onEnd() {},
            onDrain() {},
            onClose(err) {
              if (err) reject(err);
            },
          });
        });
        thirdConn.destroy();

        // 2. Egress ops rate limiter (2 ops / 60s) allows 2 UDP packets and drops the next 3!
        const replies = [];
        const udpHandle = backend.udp(
          { host: "127.0.0.1", port: udpPort },
          {
            onMessage(pkt) {
              replies.push(Buffer.from(pkt).toString("utf8"));
            },
            onClose() {},
          },
        );
        for (let i = 0; i < 5; i++) {
          udpHandle.send(new TextEncoder().encode(`pkt-${i}`));
        }
        await new Promise((r) => setTimeout(r, 80));
        udpHandle.close();

        assert.equal(udpPacketsSeen, 2, "only 2 UDP datagrams should pass the 2-op bucket");
        assert.equal(replies.length, 2);
      } finally {
        backend.close?.();
      }
    } finally {
      for (const s of heldSockets) s.destroy();
      server.close();
      udpEcho.close();
    }
  });
});

import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { P9IdentityError, serveP9Exports } from "./p9.mjs";

const encoder = new TextEncoder();

const Rlerror = 7;
const Tstatfs = 8;
const Tlopen = 12;
const Trename = 20;
const Tgetattr = 24;
const Treaddir = 40;
const Tmkdir = 72;
const Trenameat = 74;
const Tversion = 100;
const Tattach = 104;
const Twalk = 110;
const Twrite = 118;
const Tclunk = 120;

const EIO = 5;
const ENOMEM = 12;

function buildMsg(type, tag, buildPayload) {
  const chunks = [];
  const w = {
    u8(v) {
      chunks.push(Uint8Array.of(v & 0xff));
    },
    u16(v) {
      const b = new Uint8Array(2);
      new DataView(b.buffer).setUint16(0, v, true);
      chunks.push(b);
    },
    u32(v) {
      const b = new Uint8Array(4);
      new DataView(b.buffer).setUint32(0, v >>> 0, true);
      chunks.push(b);
    },
    u64(v) {
      const b = new Uint8Array(8);
      new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
      chunks.push(b);
    },
    str(s) {
      const b = encoder.encode(s);
      this.u16(b.length);
      chunks.push(b);
    },
  };
  buildPayload(w);
  const payloadLen = chunks.reduce((s, c) => s + c.length, 0);
  const total = 7 + payloadLen;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, total, true);
  out[4] = type;
  view.setUint16(5, tag, true);
  let off = 7;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function createMockVsock() {
  const pendingConns = [];
  let acceptResolve = null;
  let closed = false;

  const vsock = {
    adopt(connection) {
      const conn = pendingConns.shift();
      assert.deepEqual(conn.saveState(), connection);
      return conn;
    },
    listen(_port) {
      return {
        async accept() {
          if (closed) return null;
          if (pendingConns.length > 0) return pendingConns.shift();
          return new Promise((resolve) => {
            acceptResolve = resolve;
          });
        },
        close() {
          closed = true;
          if (acceptResolve) {
            const fn = acceptResolve;
            acceptResolve = null;
            fn(null);
          }
        },
      };
    },
  };

  function connectClient() {
    const c2s = new TransformStream();
    const s2c = new TransformStream();
    const serverConn = {
      saveState: () => ({ localPort: 564, remotePort: 1234 }),
      readable: c2s.readable,
      writable: s2c.writable,
      close() {
        c2s.readable.cancel().catch(() => {});
        s2c.writable.close().catch(() => {});
      },
    };
    if (acceptResolve) {
      const fn = acceptResolve;
      acceptResolve = null;
      fn(serverConn);
    } else {
      pendingConns.push(serverConn);
    }

    const writer = c2s.writable.getWriter();
    const reader = s2c.readable.getReader();
    let buf = new Uint8Array(0);

    return {
      async rpc(msg) {
        await writer.write(msg);
        while (true) {
          if (buf.length >= 4) {
            const len = new DataView(buf.buffer, buf.byteOffset, 4).getUint32(0, true);
            if (buf.length >= len) {
              const frame = buf.subarray(0, len);
              buf = buf.subarray(len);
              const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
              return {
                type: frame[4],
                tag: view.getUint16(5, true),
                errno: frame[4] === Rlerror ? view.getUint32(7, true) : null,
                frame,
              };
            }
          }
          const { value, done } = await reader.read();
          if (done) throw new Error("9p server closed stream");
          const merged = new Uint8Array(buf.length + value.length);
          merged.set(buf, 0);
          merged.set(value, buf.length);
          buf = merged;
        }
      },
      async close() {
        await writer.close().catch(() => {});
        await reader.cancel().catch(() => {});
      },
    };
  }

  return { vsock, connectClient };
}

test("Unavailable 9P share attaches at root and returns EIO for filesystem ops", async () => {
  const { vsock, connectClient } = createMockVsock();
  const server = await serveP9Exports(vsock, 564, [{ kind: "unavailable", tag: "missing_ext" }]);
  const client = connectClient();

  try {
    const ver = await client.rpc(
      buildMsg(Tversion, 0xffff, (w) => {
        w.u32(131072);
        w.str("9P2000.L");
      }),
    );
    assert.equal(ver.type, Tversion + 1);

    const att = await client.rpc(
      buildMsg(Tattach, 1, (w) => {
        w.u32(1);
        w.u32(0xffffffff);
        w.str("root");
        w.str("missing_ext");
      }),
    );
    assert.equal(att.type, Tattach + 1);

    const ga = await client.rpc(
      buildMsg(Tgetattr, 2, (w) => {
        w.u32(1);
        w.u64(0x7ffn);
      }),
    );
    assert.equal(ga.type, Tgetattr + 1);

    // Zero-element walk clones root fid (needed by Linux 9p client before open/getattr).
    const clone = await client.rpc(
      buildMsg(Twalk, 3, (w) => {
        w.u32(1);
        w.u32(2);
        w.u16(0);
      }),
    );
    assert.equal(clone.type, Twalk + 1);

    // Walking into a child, opening, readdir, and mkdir all return EIO.
    const walkChild = await client.rpc(
      buildMsg(Twalk, 4, (w) => {
        w.u32(1);
        w.u32(3);
        w.u16(1);
        w.str("secret.txt");
      }),
    );
    assert.equal(walkChild.type, Rlerror);
    assert.equal(walkChild.errno, EIO);

    const openRes = await client.rpc(
      buildMsg(Tlopen, 5, (w) => {
        w.u32(2);
        w.u32(0);
      }),
    );
    assert.equal(openRes.type, Rlerror);
    assert.equal(openRes.errno, EIO);

    const readdirRes = await client.rpc(
      buildMsg(Treaddir, 6, (w) => {
        w.u32(2);
        w.u64(0n);
        w.u32(4096);
      }),
    );
    assert.equal(readdirRes.type, Rlerror);
    assert.equal(readdirRes.errno, EIO);

    const statfs = await client.rpc(buildMsg(Tstatfs, 10, (w) => w.u32(1)));
    assert.equal(statfs.type, Rlerror);
    assert.equal(statfs.errno, EIO);

    const mkdirRes = await client.rpc(
      buildMsg(Tmkdir, 7, (w) => {
        w.u32(1);
        w.str("sub");
        w.u32(0o755);
      }),
    );
    assert.equal(mkdirRes.type, Rlerror);
    assert.equal(mkdirRes.errno, EIO);

    const clunk1 = await client.rpc(buildMsg(Tclunk, 8, (w) => w.u32(1)));
    const clunk2 = await client.rpc(buildMsg(Tclunk, 9, (w) => w.u32(2)));
    assert.equal(clunk1.type, Tclunk + 1);
    assert.equal(clunk2.type, Tclunk + 1);
    assert.equal(server.stateBytesUsed, 0);
  } finally {
    await client.close();
    await server.close();
  }
});

test("9P server enforces stateLimitBytes with ENOMEM and reclaims state on Tclunk", async () => {
  const dir = mkdtempSync(join(tmpdir(), "p9-limit-"));
  writeFileSync(join(dir, "hello.txt"), "hi");
  const { vsock, connectClient } = createMockVsock();
  // 600 bytes allows 2 root fids (256 * 2 = 512), rejects a 3rd fid (768 > 600).
  const server = await serveP9Exports(
    vsock,
    564,
    [{ kind: "directory", tag: "work", host_path: dir, readonly: false }],
    { stateLimitBytes: 600 },
  );
  const client = connectClient();

  try {
    await client.rpc(
      buildMsg(Tversion, 0xffff, (w) => {
        w.u32(131072);
        w.str("9P2000.L");
      }),
    );

    const att1 = await client.rpc(
      buildMsg(Tattach, 1, (w) => {
        w.u32(10);
        w.u32(0xffffffff);
        w.str("root");
        w.str("work");
      }),
    );
    assert.equal(att1.type, Tattach + 1);

    const walk2 = await client.rpc(
      buildMsg(Twalk, 2, (w) => {
        w.u32(10);
        w.u32(11);
        w.u16(0);
      }),
    );
    assert.equal(walk2.type, Twalk + 1);

    const list = () => client.rpc(buildMsg(Treaddir, 8, (w) => {
      w.u32(10);
      w.u64(0n);
      w.u32(4096);
    }));
    const before = server.stateBytesUsed;
    writeFileSync(join(dir, "second.txt"), "more");
    assert.equal((await list()).errno, ENOMEM);
    assert.equal(server.stateBytesUsed, before);
    rmSync(join(dir, "second.txt"));

    // Third fid exceeds 600-byte limit -> ENOMEM.
    const walk3 = await client.rpc(
      buildMsg(Twalk, 3, (w) => {
        w.u32(10);
        w.u32(12);
        w.u16(0);
      }),
    );
    assert.equal(walk3.type, Rlerror);
    assert.equal(walk3.errno, ENOMEM);

    // Clunking fid 11 reclaims budget so fid 12 now succeeds.
    const clunk11 = await client.rpc(buildMsg(Tclunk, 4, (w) => w.u32(11)));
    assert.equal(clunk11.type, Tclunk + 1);

    const walk3Retry = await client.rpc(
      buildMsg(Twalk, 5, (w) => {
        w.u32(10);
        w.u32(12);
        w.u16(0);
      }),
    );
    assert.equal(walk3Retry.type, Twalk + 1);

    const listing = await list();
    assert.equal(listing.type, Treaddir + 1);
    assert.match(new TextDecoder().decode(listing.frame), /hello.txt/);
    await client.rpc(buildMsg(Tclunk, 6, (w) => w.u32(10)));
    await client.rpc(buildMsg(Tclunk, 7, (w) => w.u32(12)));
    assert.equal(server.stateBytesUsed, 0);
  } finally {
    await client.close();
    await server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeShare(t, privateCopy = true) {
  const dir = mkdtempSync(join(tmpdir(), "msb-fid-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "log"), "before");
  return { kind: "directory", tag: "data", host_path: dir, private_copy: privateCopy };
}

const EMPTY_REFS = { runtime_share_referenced: false, active_mount_roots: [] };

async function savedState(server, activeRefs = EMPTY_REFS, options = {}) {
  await new Promise((resolve) => setImmediate(resolve));
  return JSON.parse(JSON.stringify(server.save(activeRefs, options)));
}

async function openWriter(t, source, parts = ["log"], options = {}) {
  const first = createMockVsock();
  const server = await serveP9Exports(first.vsock, 564, [source], options);
  const client = first.connectClient();
  t.after(async () => { await client.close(); await server.close(); });

  const attach = await client.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1);
    w.u32(0xffffffff);
    w.str("root");
    w.str(source.tag);
  }));
  assert.equal(attach.type, Tattach + 1);
  const walk = await client.rpc(buildMsg(Twalk, 2, (w) => {
    w.u32(1);
    w.u32(2);
    w.u16(parts.length);
    for (const part of parts) w.str(part);
  }));
  assert.equal(walk.type, Twalk + 1);
  const open = await client.rpc(buildMsg(Tlopen, 3, (w) => {
    w.u32(2);
    w.u32(0o2001); // O_APPEND | O_WRONLY
  }));
  assert.equal(open.type, Tlopen + 1);
  const write = buildMsg(Twrite, 4, (w) => {
    w.u32(2);
    w.u64(0);
    w.u32(1);
    w.u8(33);
  });

  return { client, server, attach, write };
}

test("9P restores open fids against the child export and keeps unavailable fids at EIO", async (t) => {
  const source = makeShare(t);
  const { server, attach, write } = await openWriter(t, source);
  const restore = await savedState(server);

  for (const share of [makeShare(t), { kind: "unavailable", tag: "data" }]) {
    const next = createMockVsock();
    const child = next.connectClient();
    const restored = await serveP9Exports(next.vsock, 564, [share], { restore });
    t.after(async () => { await child.close(); await restored.close(); });
    assert.deepEqual(restored.keep, ["1234:564"]);

    const reply = await child.rpc(write);
    if (share.kind === "unavailable") {
      assert.equal(reply.errno, EIO);
      const second = await savedState(restored);
      assert.deepEqual(second, restore);
      const fork = createMockVsock();
      const forkClient = fork.connectClient();
      const forkServer = await serveP9Exports(fork.vsock, 564, [share], { restore: second });
      t.after(async () => { await forkClient.close(); await forkServer.close(); });
      assert.equal((await forkClient.rpc(write)).errno, EIO);
    } else {
      assert.equal(reply.type, Twrite + 1);
      assert.equal(readFileSync(join(share.host_path, "log"), "utf8"), "before!");
      assert.equal(readFileSync(join(source.host_path, "log"), "utf8"), "before");
      const stat = await child.rpc(buildMsg(Tgetattr, 5, (w) => {
        w.u32(1);
        w.u64(0x7ffn);
      }));
      assert.deepEqual(stat.frame.slice(20, 28), attach.frame.slice(12, 20));
    }
  }
  // A present export with a missing open file must fail without recreating it.
  const missing = makeShare(t);
  rmSync(join(missing.host_path, "log"));
  const absent = createMockVsock();
  const absentClient = absent.connectClient();
  t.after(() => absentClient.close());
  await assert.rejects(serveP9Exports(absent.vsock, 564, [missing], { restore }), { code: "ENOENT" });
  assert.throws(() => readFileSync(join(missing.host_path, "log")), { code: "ENOENT" });

  const invalid = createMockVsock();
  const badClient = invalid.connectClient();
  t.after(() => badClient.close());
  restore[0].fids.find((entry) => entry.fid === 2).flags = 0o1001; // Never replay O_TRUNC.
  await assert.rejects(serveP9Exports(invalid.vsock, 564, [source], { restore }), /access mode/);
  assert.equal(readFileSync(join(source.host_path, "log"), "utf8"), "before");
});

for (const [type, label] of [[Trename, "Trename"], [Trenameat, "Trenameat"]]) {
  test(`${label} moves open fids and descendants before restoring a private copy`, async (t) => {
    const source = makeShare(t);
    const directory = type === Trenameat;
    const from = directory ? "sub" : "log";
    const to = directory ? "sub2" : "rotated";
    const parts = directory ? [from, "log"] : [from];
    if (directory) {
      mkdirSync(join(source.host_path, from));
      writeFileSync(join(source.host_path, ...parts), "before");
    }
    const { server, client, write } = await openWriter(t, source, parts);
    const before = server.stateBytesUsed;
    const rename = await client.rpc(buildMsg(type, 5, (w) => {
      w.u32(directory ? 1 : 2);
      if (directory) w.str(from);
      w.u32(1);
      w.str(to);
    }));
    assert.equal(rename.type, type + 1);
    assert.equal(server.stateBytesUsed, before + (to.length - from.length) * 2);
    if (directory) mkdirSync(join(source.host_path, from));
    writeFileSync(join(source.host_path, ...parts), "new");

    const restore = await savedState(server);
    const child = makeShare(t);
    cpSync(source.host_path, child.host_path, { recursive: true });
    const next = createMockVsock();
    const writer = next.connectClient();
    const restored = await serveP9Exports(next.vsock, 564, [child], { restore });
    t.after(async () => { await writer.close(); await restored.close(); });
    assert.equal((await writer.rpc(write)).type, Twrite + 1);
    assert.equal(readFileSync(join(child.host_path, to, ...parts.slice(1)), "utf8"), "before!");
    assert.equal(readFileSync(join(child.host_path, ...parts), "utf8"), "new");
    assert.deepEqual(await savedState(restored), restore);
  });
}

test("9P rejects an external replacement at capture and restore, even with a surviving link", async (t) => {
  const share = makeShare(t, false);
  const { server } = await openWriter(t, share);
  const restore = await savedState(server);
  const log = join(share.host_path, "log");
  renameSync(log, join(share.host_path, "old"));
  writeFileSync(log, "replacement");
  assert.throws(() => server.save(EMPTY_REFS), /file descriptor identity/);

  const next = createMockVsock();
  const client = next.connectClient();
  t.after(() => client.close());
  await assert.rejects(serveP9Exports(next.vsock, 564, [share], { restore }), /file identity changed/);
  assert.equal(readFileSync(log, "utf8"), "replacement");
});

test("9P refuses to capture an unlinked open file and leaves the writer usable", async (t) => {
  const share = makeShare(t);
  const { client, server, write } = await openWriter(t, share);
  await savedState(server);
  rmSync(join(share.host_path, "log"));
  assert.throws(() => server.save(EMPTY_REFS), /file descriptor identity.*unlinked/);
  assert.equal((await client.rpc(write)).type, Twrite + 1);
});

test("9P refuses over-budget rename before moving the host file", async (t) => {
  const share = makeShare(t);
  const { server, client } = await openWriter(t, share, ["log"], { stateLimitBytes: 1062 });
  const rename = await client.rpc(buildMsg(Trenameat, 5, (w) => {
    w.u32(1);
    w.str("log");
    w.u32(1);
    w.str("longer-name");
  }));
  assert.equal(rename.errno, ENOMEM);
  assert.equal(readFileSync(join(share.host_path, "log"), "utf8"), "before");
  await savedState(server);
});

test("9P never reopens a present external file without captured identity evidence", async (t) => {
  const share = makeShare(t, false);
  const { server } = await openWriter(t, share);
  const restore = await savedState(server);
  const fid = restore[0].fids.find((entry) => entry.fid === 2);
  assert.equal(fid.identity.kind, "file");
  delete fid.identity;
  const next = createMockVsock();
  const client = next.connectClient();
  t.after(() => client.close());
  await assert.rejects(serveP9Exports(next.vsock, 564, [share], { restore }), /file identity changed/);
});

test("9P refuses an open runtime file but keeps the root mounted and the source usable", async (t) => {
  const share = { ...makeShare(t, false), tag: "msb_runtime" };
  const { server, client, write } = await openWriter(t, share);
  await assert.rejects(savedState(server), /open file under \/\.msb/);
  assert.equal((await client.rpc(write)).type, Twrite + 1);
  assert.equal((await client.rpc(buildMsg(Tclunk, 5, (w) => w.u32(2)))).type, Tclunk + 1);
  const [session] = await savedState(server);
  assert.deepEqual(session.fids.map((fid) => fid.parts), [[]]);
});

for (const missing of ["file", "parent"]) {
  test(`9P reports a missing external ${missing} as an identity failure`, async (t) => {
    const share = makeShare(t, false);
    const dir = join(share.host_path, "sub");
    mkdirSync(dir);
    writeFileSync(join(dir, "log"), "old");
    const { server } = await openWriter(t, share, ["sub", "log"]);
    const restore = await savedState(server);
    rmSync(dir, { recursive: true });
    if (missing === "parent") writeFileSync(dir, "replacement");
    else mkdirSync(dir);

    const next = createMockVsock();
    const client = next.connectClient();
    t.after(() => client.close());
    await assert.rejects(serveP9Exports(next.vsock, 564, [share], { restore }), P9IdentityError);
  });
}

test("9P permits runtime mountpoints but refuses open or walked guest-created directories", async (t) => {
  const share = { ...makeShare(t, false), tag: "msb_runtime" };
  mkdirSync(join(share.host_path, "scripts"));
  mkdirSync(join(share.host_path, "custom"));
  const { server } = await openWriter(t, share, ["scripts"]);
  await savedState(server);
  const custom = await openWriter(t, share, ["custom"]);
  await assert.rejects(savedState(custom.server), /open directory under \/\.msb/);

  // Walked (non-Tlopen) guest-created directory, such as a process cwd under /.msb/custom.
  const walked = createMockVsock();
  const walkedServer = await serveP9Exports(walked.vsock, 564, [share]);
  const walkedClient = walked.connectClient();
  t.after(async () => { await walkedClient.close(); await walkedServer.close(); });
  assert.equal((await walkedClient.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1);
    w.u32(0xffffffff);
    w.str("root");
    w.str(share.tag);
  }))).type, Tattach + 1);
  assert.equal((await walkedClient.rpc(buildMsg(Twalk, 2, (w) => {
    w.u32(1);
    w.u32(2);
    w.u16(1);
    w.str("custom");
  }))).type, Twalk + 1);
  await assert.rejects(savedState(walkedServer), /guest-created directory under \/\.msb/);
});

test("9P rejects an external directory descriptor replaced at capture or restore", async (t) => {
  const share = makeShare(t, false);
  const dir = join(share.host_path, "dr");
  mkdirSync(dir);
  writeFileSync(join(dir, "file"), "ORIG");
  const { server } = await openWriter(t, share, ["dr"]);
  const restore = await savedState(server);
  const fid = restore[0].fids.find((entry) => entry.fid === 2);
  assert.equal(fid.openDirectory, true);
  assert.equal(fid.identity.kind, "dir");

  // Intact directory restores and round-trips cleanly.
  const ok = createMockVsock();
  const okClient = ok.connectClient();
  const okServer = await serveP9Exports(ok.vsock, 564, [share], { restore });
  t.after(async () => { await okClient.close(); await okServer.close(); });
  assert.deepEqual(await savedState(okServer), restore);

  // Replacing the directory rejects both subsequent capture and restore.
  renameSync(dir, join(share.host_path, "dr-old"));
  mkdirSync(dir);
  writeFileSync(join(dir, "file"), "REPLACEMENT");
  assert.throws(() => server.save(EMPTY_REFS), /directory descriptor identity/);

  const replaced = createMockVsock();
  const replacedClient = replaced.connectClient();
  t.after(() => replacedClient.close());
  await assert.rejects(serveP9Exports(replaced.vsock, 564, [share], { restore }), P9IdentityError);

  // Deleting the directory also produces an explicit identity failure.
  rmSync(dir, { recursive: true });
  const missing = createMockVsock();
  const missingClient = missing.connectClient();
  t.after(() => missingClient.close());
  await assert.rejects(serveP9Exports(missing.vsock, 564, [share], { restore }), P9IdentityError);
});

for (const kind of ["dir", "file"]) {
  test(`9P rejects a walked external ${kind} (cwd or O_PATH) replaced at capture or restore`, async (t) => {
    const share = makeShare(t, false);
    const name = kind === "dir" ? "dr" : "entry";
    const target = join(share.host_path, name);
    if (kind === "dir") {
      mkdirSync(target);
      writeFileSync(join(target, "file"), "ORIG");
    } else {
      writeFileSync(target, "ORIG");
    }

    const first = createMockVsock();
    const server = await serveP9Exports(first.vsock, 564, [share]);
    const client = first.connectClient();
    t.after(async () => { await client.close(); await server.close(); });
    assert.equal((await client.rpc(buildMsg(Tattach, 1, (w) => {
      w.u32(1); w.u32(0xffffffff); w.str("root"); w.str(share.tag);
    }))).type, Tattach + 1);
    assert.equal((await client.rpc(buildMsg(Twalk, 2, (w) => {
      w.u32(1); w.u32(2); w.u16(1); w.str(name);
    }))).type, Twalk + 1);

    const restore = await savedState(server);
    const fid = restore[0].fids.find((entry) => entry.fid === 2);
    assert.equal(fid.identity.kind, kind);

    // Intact entry restores and round-trips cleanly.
    const ok = createMockVsock();
    const okClient = ok.connectClient();
    const okServer = await serveP9Exports(ok.vsock, 564, [share], { restore });
    t.after(async () => { await okClient.close(); await okServer.close(); });
    assert.deepEqual(await savedState(okServer), restore);

    // Renaming the entry away (leaving original name absent) also rejects capture.
    renameSync(target, join(share.host_path, `${name}-old`));
    assert.throws(() => server.save(EMPTY_REFS), /path descriptor identity/);

    // Recreating a replacement at the original name rejects both capture and restore.
    if (kind === "dir") {
      mkdirSync(target);
      writeFileSync(join(target, "file"), "REPLACEMENT");
    } else {
      writeFileSync(target, "REPLACEMENT");
    }
    assert.throws(() => server.save(EMPTY_REFS), /path descriptor identity/);

    const replaced = createMockVsock();
    const replacedClient = replaced.connectClient();
    t.after(() => replacedClient.close());
    await assert.rejects(serveP9Exports(replaced.vsock, 564, [share], { restore }), P9IdentityError);
  });
}

test("9P permits cached runtime files under /.msb but refuses guest-created walked (O_PATH) files", async (t) => {
  const share = { ...makeShare(t, false), tag: "msb_runtime" };
  mkdirSync(join(share.host_path, "scripts"));
  writeFileSync(join(share.host_path, "heartbeat.json"), "{}");
  writeFileSync(join(share.host_path, "scripts", "proof"), "guest");
  writeFileSync(join(share.host_path, "proof"), "guest");

  const ok = createMockVsock();
  const okServer = await serveP9Exports(ok.vsock, 564, [share]);
  const okClient = ok.connectClient();
  t.after(async () => { await okClient.close(); await okServer.close(); });
  assert.equal((await okClient.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1); w.u32(0xffffffff); w.str("root"); w.str(share.tag);
  }))).type, Tattach + 1);
  assert.equal((await okClient.rpc(buildMsg(Twalk, 2, (w) => {
    w.u32(1); w.u32(2); w.u16(1); w.str("heartbeat.json");
  }))).type, Twalk + 1);
  await savedState(okServer);

  assert.equal((await okClient.rpc(buildMsg(Twalk, 3, (w) => {
    w.u32(1); w.u32(3); w.u16(2); w.str("scripts"); w.str("proof");
  }))).type, Twalk + 1);
  await assert.rejects(savedState(okServer), /guest-created file under \/\.msb/);
  assert.equal((await okClient.rpc(buildMsg(Tclunk, 4, (w) => w.u32(3)))).type, Tclunk + 1);

  assert.equal((await okClient.rpc(buildMsg(Twalk, 5, (w) => {
    w.u32(1); w.u32(5); w.u16(1); w.str("proof");
  }))).type, Twalk + 1);
  await assert.rejects(savedState(okServer), /guest-created file under \/\.msb/);
});

test("9P enforces active mount-root identity, /.msb workload references, and idle vs active single-file binds", async (t) => {
  // 1. Active mount-root reference refuses replacement while idle mount root remaps.
  const dirA = makeShare(t, false);
  const dirB = makeShare(t, false);
  const dirConn = createMockVsock();
  const dirServer = await serveP9Exports(dirConn.vsock, 564, [dirA]);
  const dirClient = dirConn.connectClient();
  t.after(async () => { await dirClient.close(); await dirServer.close(); });
  assert.equal((await dirClient.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1); w.u32(0xffffffff); w.str("root"); w.str(dirA.tag);
  }))).type, Tattach + 1);
  const idleDirRestore = await savedState(dirServer, EMPTY_REFS);
  const activeDirRestore = await savedState(dirServer, { runtime_share_referenced: false, active_mount_roots: [dirA.tag] });
  await assert.rejects(savedState(dirServer, null), /missing guest 9P active-reference evidence/);
  const legacyDirRestore = await savedState(dirServer, null, { legacyAgent: true });

  const idleRemap = createMockVsock();
  const idleRemapClient = idleRemap.connectClient();
  const idleRemapServer = await serveP9Exports(idleRemap.vsock, 564, [dirB], { restore: idleDirRestore });
  t.after(async () => { await idleRemapClient.close(); await idleRemapServer.close(); });

  const activeRemap = createMockVsock();
  const activeRemapClient = activeRemap.connectClient();
  t.after(() => activeRemapClient.close());
  await assert.rejects(serveP9Exports(activeRemap.vsock, 564, [dirB], { restore: activeDirRestore }), P9IdentityError);

  const legacyRemap = createMockVsock();
  const legacyClient = legacyRemap.connectClient();
  t.after(() => legacyClient.close());
  await assert.rejects(serveP9Exports(legacyRemap.vsock, 564, [dirB], { restore: legacyDirRestore }), P9IdentityError);

  // 2. Active workload reference to /.msb (or missing modern evidence) blocks capture;
  // legacy non-p9_resume agents still allow cached tls/host-cas.pem dentries.
  const rtShare = { ...makeShare(t, false), tag: "msb_runtime" };
  const rtConn = createMockVsock();
  const rtServer = await serveP9Exports(rtConn.vsock, 564, [rtShare]);
  const rtClient = rtConn.connectClient();
  t.after(async () => { await rtClient.close(); await rtServer.close(); });
  assert.equal((await rtClient.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1); w.u32(0xffffffff); w.str("root"); w.str(rtShare.tag);
  }))).type, Tattach + 1);
  await assert.rejects(
    savedState(rtServer, { runtime_share_referenced: true, active_mount_roots: [] }),
    /workload reference under \/\.msb/,
  );
  await assert.rejects(
    savedState(rtServer, { observation_failed: true, runtime_share_referenced: false, active_mount_roots: [] }),
    /active-reference observation failed/,
  );
  await assert.rejects(savedState(rtServer, null), /missing guest 9P active-reference evidence/);
  mkdirSync(join(rtShare.host_path, "tls"));
  writeFileSync(join(rtShare.host_path, "tls", "host-cas.pem"), "CA");
  assert.equal((await rtClient.rpc(buildMsg(Twalk, 2, (w) => {
    w.u32(1); w.u32(2); w.u16(2); w.str("tls"); w.str("host-cas.pem");
  }))).type, Twalk + 1);
  await assert.rejects(savedState(rtServer, EMPTY_REFS), /guest-created file under \/\.msb/);
  await savedState(rtServer, null, { legacyAgent: true });

  // 3. Single-file bind mount: idle remaps cleanly, active O_PATH/fd refuses replacement.
  const fA = join(dirA.host_path, "single");
  const fB = join(dirB.host_path, "single");
  writeFileSync(fA, "ORIG");
  writeFileSync(fB, "REPL");
  const sfA = { kind: "single-file", tag: "sf", host_path: fA, filename: "single", readonly: false, private_copy: false };
  const sfB = { kind: "single-file", tag: "sf", host_path: fB, filename: "single", readonly: false, private_copy: false };
  const sfConn = createMockVsock();
  const sfServer = await serveP9Exports(sfConn.vsock, 564, [sfA]);
  const sfClient = sfConn.connectClient();
  t.after(async () => { await sfClient.close(); await sfServer.close(); });
  assert.equal((await sfClient.rpc(buildMsg(Tattach, 1, (w) => {
    w.u32(1); w.u32(0xffffffff); w.str("root"); w.str(sfA.tag);
  }))).type, Tattach + 1);
  assert.equal((await sfClient.rpc(buildMsg(Twalk, 2, (w) => {
    w.u32(1); w.u32(2); w.u16(1); w.str("single");
  }))).type, Twalk + 1);
  const idleSfRestore = await savedState(sfServer, { runtime_share_referenced: false, active_mount_roots: [] });
  const activeSfRestore = await savedState(sfServer, { runtime_share_referenced: false, active_mount_roots: ["sf"] });

  const sfOk = createMockVsock();
  const sfOkClient = sfOk.connectClient();
  const sfOkServer = await serveP9Exports(sfOk.vsock, 564, [sfB], { restore: idleSfRestore });
  t.after(async () => { await sfOkClient.close(); await sfOkServer.close(); });

  const sfFail = createMockVsock();
  const sfFailClient = sfFail.connectClient();
  t.after(() => sfFailClient.close());
  await assert.rejects(serveP9Exports(sfFail.vsock, 564, [sfB], { restore: activeSfRestore }), P9IdentityError);
});

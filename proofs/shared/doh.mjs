// SPDX-License-Identifier: Apache-2.0 OR MIT
// A stand-in for DNS over HTTPS (RFC 8484), dependency-free, on 127.0.0.1:
// an authoritative answerer for one test zone behind a DNS over HTTPS front.
// No query is ever forwarded anywhere: a name the zone does not hold gets
// NXDOMAIN (or NODATA for a name that only has names below it), and no
// request leaves this machine.
//
// - One port takes TLS (the run's throwaway CA, for clients that can trust
//   it) and plain HTTP (for the CLI's documented loopback test switch),
//   told apart by the first byte as proofs/shared/https-host.mjs does.
// - `POST /dns-query` with `Content-Type: application/dns-message`, and
//   `GET /dns-query?dns=<base64url>`; anything else is 404 or 415.
// - Records are TXT only, given as lists of character-strings. A switch
//   answers SERVFAIL to everything, as a validating resolver does for a
//   bogus answer.
// - Every request is logged: time, transport, method, the question (name,
//   type, class), the EDNS DO bit and message id, and the answer's rcode
//   and record count. The log is what the proof reads to show which names
//   a client asked for.
//
// Used two ways: `startDoh(...)` forks this file as a child process (so a
// parent blocked in a synchronous call never freezes it) and talks to it
// over IPC; run directly, it is that child.

import { fork } from "node:child_process";
import { closeSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { connect, createServer as createNetServer } from "node:net";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, TXT: 16, AAAA: 28, OPT: 41 };
const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));
export const RCODE = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3, REFUSED: 5 };
const RCODE_NAME = Object.fromEntries(Object.entries(RCODE).map(([k, v]) => [v, k]));

// ------------------------------------------------------------ DNS wire format

/** Reads a (possibly compressed) name at `at`; returns [name, next offset]. */
function readName(msg, at) {
  const labels = [];
  let next;
  let jumps = 0;
  for (;;) {
    if (at >= msg.length) {
      throw new Error("name runs past the message");
    }
    const len = msg[at];
    if (len === 0) {
      at += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (++jumps > 16) {
        throw new Error("compression loop");
      }
      next ??= at + 2;
      at = ((len & 0x3f) << 8) | msg[at + 1];
      continue;
    }
    labels.push(msg.subarray(at + 1, at + 1 + len).toString("latin1"));
    at += 1 + len;
  }
  return [labels.join("."), next ?? at];
}

function encodeName(name) {
  const parts = name.replace(/\.$/, "").split(".").filter(Boolean);
  return Buffer.concat([...parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p, "latin1")])), Buffer.from([0])]);
}

/** Parses a query: id, flags, the one question, and whether an OPT record sets DO. */
export function parseQuery(msg) {
  if (msg.length < 12) {
    throw new Error("shorter than a DNS header");
  }
  const id = msg.readUInt16BE(0);
  const flags = msg.readUInt16BE(2);
  const qd = msg.readUInt16BE(4);
  const an = msg.readUInt16BE(6);
  const ns = msg.readUInt16BE(8);
  const ar = msg.readUInt16BE(10);
  if (qd !== 1) {
    throw new Error(`${qd} questions`);
  }
  let [qname, at] = readName(msg, 12);
  const qtype = msg.readUInt16BE(at);
  const qclass = msg.readUInt16BE(at + 2);
  const questionEnd = at + 4;
  at = questionEnd;
  let edns;
  for (let i = 0; i < an + ns + ar; i++) {
    const [, after] = readName(msg, at);
    const type = msg.readUInt16BE(after);
    const cls = msg.readUInt16BE(after + 2);
    const ttl = msg.readUInt32BE(after + 4);
    const rdlen = msg.readUInt16BE(after + 8);
    if (type === TYPE.OPT) {
      edns = { udpSize: cls, do: (ttl & 0x8000) !== 0 };
    }
    at = after + 10 + rdlen;
  }
  return { id, flags, qname: qname.toLowerCase(), qtype, qclass, question: msg.subarray(12, questionEnd), edns };
}

/** Builds the answer to `q` with `rcode` and TXT records (each a list of strings). */
export function buildAnswer(q, rcode, txts = [], ttl = 3600) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(q.id, 0);
  // QR, the query's opcode and RD, AA set, RA clear (an authority, not a resolver).
  const flags = 0x8000 | (q.flags & 0x7800) | 0x0400 | (q.flags & 0x0100) | (rcode & 0x0f);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(txts.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(q.edns ? 1 : 0, 10);
  const answers = txts.map((strings) => {
    const rdata = Buffer.concat(
      strings.map((s) => {
        const b = Buffer.from(s, "latin1");
        if (b.length > 255) {
          throw new Error("a character-string over 255 bytes");
        }
        return Buffer.concat([Buffer.from([b.length]), b]);
      }),
    );
    const fixed = Buffer.alloc(10);
    fixed.writeUInt16BE(TYPE.TXT, 0);
    fixed.writeUInt16BE(1, 2);
    fixed.writeUInt32BE(ttl, 4);
    fixed.writeUInt16BE(rdata.length, 8);
    return Buffer.concat([Buffer.from([0xc0, 0x0c]), fixed, rdata]);
  });
  const opt = q.edns
    ? (() => {
        const o = Buffer.alloc(11);
        o[0] = 0; // root name
        o.writeUInt16BE(TYPE.OPT, 1);
        o.writeUInt16BE(1232, 3);
        o.writeUInt32BE(q.edns.do ? 0x8000 : 0, 5);
        o.writeUInt16BE(0, 9);
        return o;
      })()
    : Buffer.alloc(0);
  return Buffer.concat([header, q.question, ...answers, opt]);
}

/** Builds a TXT query, as a client would (id 0, RD, OPT with DO). */
export function buildQuery(name, type = TYPE.TXT, { id = 0, dnssecOk = true } = {}) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(1, 10);
  const q = Buffer.alloc(4);
  q.writeUInt16BE(type, 0);
  q.writeUInt16BE(1, 2);
  const opt = Buffer.alloc(11);
  opt.writeUInt16BE(TYPE.OPT, 1);
  opt.writeUInt16BE(1232, 3);
  opt.writeUInt32BE(dnssecOk ? 0x8000 : 0, 5);
  return Buffer.concat([header, encodeName(name), q, opt]);
}

/**
 * Splits the text of a zone file TXT line (`NAME TTL IN TXT "a" "b"`, as
 * `nightside descriptor --print-dns` prints it) into its owner name and its
 * character-strings.
 */
export function parseTxtLine(line) {
  const m = /^(\S+)\s+(\d+)\s+IN\s+TXT\s+(.+)$/.exec(line.trim());
  if (!m) {
    throw new Error(`not a TXT line: ${line}`);
  }
  const strings = [...m[3].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => x[1].replace(/\\(.)/g, "$1"));
  if (strings.length === 0) {
    throw new Error(`no quoted strings in: ${line}`);
  }
  return { name: m[1].replace(/\.$/, "").toLowerCase(), ttl: Number(m[2]), strings };
}

// ------------------------------------------------------------ the child

async function runChild({ certFile, keyFile, log }) {
  let zone = { records: {}, servfail: false };
  const entries = [];
  const now0 = Date.now();

  const answer = (msg) => {
    const q = parseQuery(msg);
    let rcode = RCODE.NOERROR;
    let txts = [];
    if (zone.servfail) {
      rcode = RCODE.SERVFAIL;
    } else if (q.qclass !== 1) {
      rcode = RCODE.REFUSED;
    } else if (zone.records[q.qname] !== undefined) {
      txts = q.qtype === TYPE.TXT ? zone.records[q.qname] : [];
    } else if (!Object.keys(zone.records).some((name) => name.endsWith(`.${q.qname}`))) {
      rcode = RCODE.NXDOMAIN;
    }
    return { q, rcode, txts, body: buildAnswer(q, rcode, txts) };
  };

  const handler = (transport) => (request, response) => {
    const chunks = [];
    request.on("data", (c) => chunks.push(c));
    request.on("end", () => {
      const url = new URL(request.url ?? "/", "http://stand-in");
      const entry = { t: Date.now() - now0, transport, method: request.method, path: url.pathname, contentType: request.headers["content-type"] };
      entries.push(entry);
      let msg;
      if (url.pathname !== "/dns-query") {
        entry.status = 404;
        response.writeHead(404).end();
        return;
      }
      if (request.method === "POST") {
        if (request.headers["content-type"] !== "application/dns-message") {
          entry.status = 415;
          response.writeHead(415).end();
          return;
        }
        msg = Buffer.concat(chunks);
      } else if (request.method === "GET" && url.searchParams.has("dns")) {
        msg = Buffer.from(url.searchParams.get("dns"), "base64url");
      } else {
        entry.status = 405;
        response.writeHead(405).end();
        return;
      }
      try {
        const a = answer(msg);
        Object.assign(entry, {
          status: 200,
          id: a.q.id,
          qname: a.q.qname,
          qtype: TYPE_NAME[a.q.qtype] ?? a.q.qtype,
          dnssecOk: a.q.edns?.do ?? false,
          rcode: RCODE_NAME[a.rcode],
          answers: a.txts.length,
        });
        response.writeHead(200, { "Content-Type": "application/dns-message", "Cache-Control": "max-age=0" });
        response.end(a.body);
      } catch (e) {
        entry.status = 400;
        entry.error = e.message;
        response.writeHead(400).end();
      }
    });
  };

  const tls = { cert: readFileSync(certFile), key: readFileSync(keyFile) };
  const secure = createHttpsServer(tls, handler("tls"));
  const plain = createHttpServer(handler("plain"));
  const listen = (server) =>
    new Promise((done, failed) => {
      server.once("error", failed);
      server.listen(0, "127.0.0.1", () => done(server.address().port));
    });
  const securePort = await listen(secure);
  const plainPort = await listen(plain);
  const sockets = new Set();
  const front = createNetServer({ allowHalfOpen: true }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => socket.destroy());
    socket.once("data", (first) => {
      socket.pause();
      const inner = connect({ host: "127.0.0.1", port: first[0] === 0x16 ? securePort : plainPort, allowHalfOpen: true });
      sockets.add(inner);
      inner.on("close", (hadError) => hadError && socket.destroy());
      inner.on("error", () => inner.destroy());
      socket.on("close", (hadError) => hadError && inner.destroy());
      inner.write(first);
      socket.pipe(inner);
      inner.pipe(socket);
      socket.resume();
    });
  });
  const port = await listen(front);
  const writeLog = () => writeFileSync(log, JSON.stringify(entries, null, 1));

  process.on("message", (m) => {
    if (m?.cmd === "zone") {
      zone = { records: {}, servfail: false, ...m.zone };
      process.send({ type: "zone" });
    } else if (m?.cmd === "log") {
      process.send({ type: "log", entries });
    } else if (m?.cmd === "clear") {
      entries.length = 0;
      process.send({ type: "clear" });
    } else if (m?.cmd === "stop") {
      writeLog();
      for (const s of sockets) {
        s.destroy();
      }
      front.close();
      secure.close();
      plain.close();
      process.send({ type: "stopped" }, () => process.exit(0));
    }
  });
  process.send({ type: "ready", port });
}

// ------------------------------------------------------------ the parent's handle

/**
 * Forks the stand-in. `tlsDir` holds cert.pem and key.pem (the run's
 * throwaway certificate for 127.0.0.1 and localhost). Resolves
 * { port, url, plainUrl, setZone(zone), log(), clear(), stop() }; `stop()`
 * also writes the log to `logs/<label>.json`.
 */
export function startDoh({ tlsDir, logs, label = "doh" }) {
  const out = openSync(join(logs, `${label}.out.log`), "a", 0o600);
  const child = fork(
    fileURLToPath(import.meta.url),
    ["--cert", join(tlsDir, "cert.pem"), "--key", join(tlsDir, "key.pem"), "--log", join(logs, `${label}.json`)],
    { stdio: ["ignore", out, out, "ipc"] },
  );
  closeSync(out);
  const waiters = new Map();
  child.on("message", (m) => {
    waiters.get(m.type)?.(m);
    waiters.delete(m.type);
  });
  const next = (type) =>
    new Promise((done, failed) => {
      const timer = setTimeout(() => failed(new Error(`DoH stand-in: no ${type} within 10 s`)), 10_000);
      waiters.set(type, (m) => {
        clearTimeout(timer);
        done(m);
      });
    });
  const ask = async (cmd, type, extra = {}) => {
    const reply = next(type);
    child.send({ cmd, ...extra });
    return reply;
  };
  let stopped;
  return next("ready").then(({ port }) => ({
    port,
    /** The URL a client given the run's CA uses. */
    url: `https://127.0.0.1:${port}/dns-query`,
    /**
     * Replaces the zone: `records` maps an owner name to its TXT records,
     * each a list of character-strings; `servfail: true` fails everything.
     */
    setZone: (zone) => ask("zone", "zone", { zone }),
    log: async () => (await ask("log", "log")).entries,
    clear: () => ask("clear", "clear"),
    stop() {
      stopped ??= ask("stop", "stopped");
      return stopped;
    },
  }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { cert: { type: "string" }, key: { type: "string" }, log: { type: "string" } } });
  runChild({ certFile: values.cert, keyFile: values.key, log: values.log }).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}

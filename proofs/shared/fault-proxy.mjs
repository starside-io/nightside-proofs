// SPDX-License-Identifier: Apache-2.0 OR MIT
// A fault-injecting TCP proxy on 127.0.0.1, dependency-free, for the flaky
// proof. It sits between a client and a drop and, driven by a seeded
// pseudo-random generator, breaks the connections it carries:
//
//   reset      the connection is reset (RST both ways) at a random byte
//              offset of the request or of the response
//   truncate   the response stops at a random byte offset and the client
//              sees a clean close (FIN) with the rest missing
//   stall      at a random offset nothing more moves either way; the drop
//              gives up on its own (10 s read timeout) when the request
//              stalls; the proxy holds the client side until STALL_CAP_MS,
//              then resets it, so a stall costs at most that long
//   latency    every connection waits a random one-way delay before its
//              first byte in each direction
//   cap        each direction of each connection is held to CAP_BPS
//   outage     windows in which every new connection is refused: closed the
//              moment it is accepted, before a byte moves; connections
//              already open go on
//
// Every decision for connection number k is drawn from a generator seeded
// with (seed, label, k), and the outage schedule from (seed, label), so a
// run with the same seed gets the same fault for its k-th connection and
// the same windows. Which request becomes the k-th connection depends on
// timing (parallel uploads race), so the plan reproduces, the exact
// interleaving does not. Every fault that fires is recorded with its time,
// connection, kind, direction, offset and request line (method and path).
//
// Used two ways: `startFaultProxy(...)` forks this file as a child process
// (so a parent blocked in a synchronous call never freezes the proxy) and
// talks to it over IPC; run directly, it is that child.

import { fork } from "node:child_process";
import { closeSync, openSync, writeFileSync } from "node:fs";
import { createServer, connect } from "node:net";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const MiB = 1_048_576;
const OPAQUE_SPAN = MiB + 4096;
const RESET_DRAIN_MS = 100;

/** The fault model. The README states these numbers. */
export const FAULT_MODEL = {
  resetRate: 0.1, // of connections: reset at a random offset of request or response
  truncateRate: 0.04, // of connections: response cut short at a random offset, clean close
  stallRate: 0.01, // of connections: everything stops at a random offset
  stallCapMs: 15_000, // the proxy resets a stalled client side after this long
  latencyMs: [5, 40], // one-way delay before the first byte, each direction
  capBytesPerSecond: 6 * MiB, // each direction of each connection
  firstOutageAfterMs: 5_000,
  outageGapMs: [10_000, 50_000], // between the end of one window and the start of the next
  shortOutageMs: [1_000, 3_000], // 80% of windows
  longOutageMs: [20_000, 30_000], // 20% of windows: longer than the CLI's retry budget
  longOutageShare: 0.2,
};

// ------------------------------------------------------------ the generator

/** mulberry32: a small, well-known 32-bit generator. Returns floats in [0, 1). */
export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function mix(...values) {
  let h = 0x811c9dc5;
  for (const v of values) {
    const s = String(v);
    for (let i = 0; i < s.length; i++) {
      h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
    }
    h = Math.imul(h ^ 0x2c, 0x01000193) >>> 0;
  }
  return h;
}

const between = (rng, [lo, hi]) => lo + rng() * (hi - lo);

/** The fault planned for connection `k`: kind, direction and offset fraction, latency. */
export function planFor(seed, label, k, model = FAULT_MODEL) {
  const rng = mulberry32(mix(seed, label, "conn", k));
  const u = rng();
  const direction = rng() < 0.5 ? "up" : "down";
  const fraction = rng();
  const latencyUp = between(rng, model.latencyMs);
  const latencyDown = between(rng, model.latencyMs);
  let kind = "none";
  if (u < model.resetRate) {
    kind = "reset";
  } else if (u < model.resetRate + model.truncateRate) {
    kind = "truncate";
  } else if (u < model.resetRate + model.truncateRate + model.stallRate) {
    kind = "stall";
  }
  return {
    kind,
    direction: kind === "truncate" ? "down" : direction,
    fraction,
    latency: { up: latencyUp, down: latencyDown },
  };
}

/** The outage windows, as [startMs, endMs] from the proxy's start, up to `horizonMs`. */
export function outageSchedule(seed, label, horizonMs, model = FAULT_MODEL) {
  const rng = mulberry32(mix(seed, label, "outages"));
  const windows = [];
  let at = model.firstOutageAfterMs + between(rng, [0, model.outageGapMs[0]]);
  while (at < horizonMs) {
    const long = rng() < model.longOutageShare;
    const length = between(rng, long ? model.longOutageMs : model.shortOutageMs);
    windows.push([Math.round(at), Math.round(at + length)]);
    at += length + between(rng, model.outageGapMs);
  }
  return windows;
}

// ------------------------------------------------------------ the child

const sleep = (ms) => new Promise((done) => setTimeout(done, Math.max(0, ms)));

/** Where the HTTP head ends in `buffer`, and the total length the head announces. */
function parseHead(buffer) {
  const end = buffer.indexOf("\r\n\r\n");
  if (end < 0) {
    return undefined;
  }
  const head = buffer.subarray(0, end).toString("latin1");
  const length = /\r\ncontent-length:\s*(\d+)/i.exec(head);
  return {
    firstLine: head.split("\r\n")[0],
    total: end + 4 + (length ? Number(length[1]) : 0),
  };
}

async function runChild({ port, target, seed, label, log, horizonMs }) {
  const model = FAULT_MODEL;
  const started = Date.now();
  const events = [];
  const counts = { reset: 0, truncate: 0, stall: 0, outage: 0, planned_not_reached: 0 };
  const requests = new Map();
  const live = new Set();
  let connections = 0;
  let tlsConnections = 0;
  const cleanDurations = [];
  // One line per connection: number, client port, when, the plan, and on
  // close how long it lived, its request and whether the fault fired.
  const connLog = [];
  let bytesUp = 0;
  let bytesDown = 0;
  let outageMs = 0;
  const now = () => Date.now() - started;
  const record = (event) => {
    const entry = { t: now(), ...event };
    events.push(entry);
    counts[event.kind] += 1;
    return entry;
  };

  function handle(client) {
    if (inOutage()) {
      connLog.push({ refused: true, port: client.remotePort, t: now() });
      // A refused window: the connection is closed (FIN) the moment it is
      // accepted, before a byte moves either way. Two other ways were tried
      // on macOS and left the client half-open, waiting out its own 120 s
      // timeout: closing the listener (connections the kernel had just
      // accepted), and a reset on accept (the client's kernel sometimes did
      // not apply an RST that came as the connection completed).
      refused += 1;
      client.on("error", () => {});
      client.destroy();
      return;
    }
    connections += 1;
    const k = connections;
    const plan = planFor(seed, label, k, model);
    const upstream = connect({ host: "127.0.0.1", port: target, allowHalfOpen: true });
    live.add(client);
    live.add(upstream);
    const conn = { k, plan, request: undefined, done: false, stalled: false, fired: false, opened: Date.now() };
    const entry = { k, port: client.remotePort, t: now(), plan: plan.kind };
    connLog.push(entry);
    const finish = () => {
      if (!conn.done) {
        conn.done = true;
        entry.ms = Date.now() - conn.opened;
        entry.request = conn.request;
        entry.fired = conn.fired;
        if (!conn.fired) {
          cleanDurations.push(Date.now() - conn.opened);
        }
        if (plan.kind !== "none" && !conn.fired) {
          counts.planned_not_reached += 1;
        }
      }
    };
    const hardReset = () => {
      for (const s of [client, upstream]) {
        if (!s.destroyed) {
          typeof s.resetAndDestroy === "function" ? s.resetAndDestroy() : s.destroy();
        }
      }
    };
    client.on("close", () => {
      live.delete(client);
      finish();
    });
    upstream.on("close", () => live.delete(upstream));
    client.on("error", () => {});
    upstream.on("error", () => {});

    const pump = (src, dst, direction) => {
      let buffered = Buffer.alloc(0);
      let head;
      let sent = 0;
      let t0;
      let chain = Promise.resolve();
      let faultAt = Infinity;
      const applies = plan.kind !== "none" && plan.direction === direction;
      src.on("data", (data) => {
        if (conn.stalled && direction === "down") {
          // Stalled: what the drop still sends is dropped, and reading on
          // lets the proxy see when the drop itself gives up and closes.
          return;
        }
        src.pause();
        chain = chain.then(async () => {
          if (conn.stalled || dst.destroyed) {
            return;
          }
          if (head === undefined) {
            buffered = Buffer.concat([buffered, data]);
            // A TLS stream (its first byte a handshake record, 0x16) shows no
            // HTTP head: it is opaque, and its fault offset is drawn over the
            // first OPAQUE_SPAN bytes, which a chunk request or answer fills.
            head =
              buffered[0] === 0x16
                ? { firstLine: "TLS", total: OPAQUE_SPAN, opaque: true }
                : (parseHead(buffered) ?? (buffered.length > 65_536 ? { firstLine: "", total: buffered.length } : undefined));
            if (head === undefined) {
              src.resume();
              return;
            }
            if (direction === "up") {
              conn.request = head.opaque ? "TLS" : head.firstLine.split(" ").slice(0, 2).join(" ");
              if (head.opaque) {
                tlsConnections += 1;
              } else {
                requests.set(conn.request, (requests.get(conn.request) ?? 0) + 1);
              }
            }
            if (applies) {
              faultAt = Math.max(1, Math.min(head.total - 1, Math.floor(plan.fraction * head.total)));
            }
            data = buffered;
            buffered = undefined;
            await sleep(plan.latency[direction]);
            t0 = Date.now();
          }
          for (let at = 0; at < data.length; ) {
            if (conn.stalled || dst.destroyed) {
              return;
            }
            let piece = data.subarray(at, at + 65_536);
            const crossing = sent < faultAt && sent + piece.length >= faultAt;
            if (crossing) {
              piece = piece.subarray(0, faultAt - sent);
            }
            await sleep(t0 + ((sent + piece.length) / model.capBytesPerSecond) * 1000 - Date.now());
            if (piece.length > 0) {
              await new Promise((done) => dst.write(piece, done));
            }
            sent += piece.length;
            at += piece.length;
            if (direction === "up") {
              bytesUp += piece.length;
            } else {
              bytesDown += piece.length;
            }
            if (crossing) {
              conn.fired = true;
              const event = { kind: plan.kind, conn: k, direction, offset: faultAt, of: head.total, request: conn.request };
              if (plan.kind === "reset") {
                record(event);
                // Nothing more is forwarded; what was already written gets
                // 100 ms to reach the client first. Reset at once, a macOS
                // client sometimes dropped the RST while bytes were still
                // queued, and hung until its own timeout.
                conn.stalled = true;
                client.pause();
                upstream.resume();
                setTimeout(hardReset, RESET_DRAIN_MS);
              } else if (plan.kind === "truncate") {
                record(event);
                conn.stalled = true;
                client.end();
                upstream.destroy();
              } else if (plan.kind === "stall") {
                conn.stalled = true;
                client.pause();
                upstream.resume();
                const since = Date.now();
                const entry = record(event);
                upstream.once("close", () => {
                  entry.dropClosedAfterMs = Date.now() - since;
                });
                setTimeout(hardReset, model.stallCapMs).unref();
              }
              return;
            }
          }
          src.resume();
        });
      });
      // A clean end is passed on once everything queued is written; an
      // abrupt close (a reset from either side) resets the other side too.
      src.on("end", () => {
        chain = chain.then(() => {
          if (!conn.stalled && !dst.destroyed) {
            dst.end();
          }
        });
      });
      src.on("close", (hadError) => {
        if (hadError) {
          chain = chain.then(() => {
            if (!conn.stalled) {
              dst.destroy();
            }
          });
        }
      });
    };
    pump(client, upstream, "up");
    pump(upstream, client, "down");
    client.resume();
  }

  const server = createServer({ pauseOnConnect: true, allowHalfOpen: true }, handle);
  await new Promise((done, failed) => {
    server.once("error", failed);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", failed);
      done();
    });
  });

  const windows = outageSchedule(seed, label, horizonMs, model);
  const inOutage = () => {
    const t = now();
    return windows.some(([from, to]) => t >= from && t < to);
  };
  let refused = 0;
  let stopping = false;
  // Every 10 s: connections opened and bytes moved so far, for the log.
  const timeline = [];
  const tick = setInterval(() => timeline.push({ t: now(), connections, refused, bytesUp, bytesDown }), 10_000);
  tick.unref();
  // Count each window once it has begun.
  for (const [from, to] of windows) {
    setTimeout(() => {
      if (!stopping) {
        record({ kind: "outage", lengthMs: to - from });
        outageMs += to - from;
      }
    }, from).unref();
  }

  const stats = () => {
    const repeated = [...requests.entries()].filter(([, n]) => n > 1);
    const sentAgain = (pattern) =>
      repeated.filter(([r]) => pattern.test(r)).reduce((sum, [, n]) => sum + n - 1, 0);
    return {
      label,
      seed,
      model,
      uptimeMs: now(),
      connections,
      tlsConnections,
      bytesUp,
      bytesDown,
      faults: { ...counts },
      faultsInjected: counts.reset + counts.truncate + counts.stall + counts.outage,
      cleanConnectionMs: (() => {
        const d = [...cleanDurations].sort((a, b) => a - b);
        const at = (q) => d[Math.min(d.length - 1, Math.floor(q * d.length))] ?? 0;
        return { count: d.length, p50: at(0.5), p90: at(0.9), max: d.at(-1) ?? 0 };
      })(),
      outageMs,
      refusedConnections: refused,
      requestsSeen: [...requests.values()].reduce((a, b) => a + b, 0),
      distinctRequests: requests.size,
      chunkPutsSentAgain: sentAgain(/^PUT \S+\/uploads\//),
      chunkGetsSentAgain: sentAgain(/^GET \S+\/messages\/[a-z2-7]{52}\/\d+\/\d+$/),
      requestsSentAgain: repeated.reduce((sum, [, n]) => sum + n - 1, 0),
    };
  };
  const writeLog = () => writeFileSync(log, JSON.stringify({ stats: stats(), windows, timeline, events, connections: connLog }));

  process.on("message", (message) => {
    if (message?.cmd === "stats") {
      process.send({ type: "stats", stats: stats() });
    } else if (message?.cmd === "stop") {
      stopping = true;
      server.close();
      for (const s of live) {
        s.destroy();
      }
      writeLog();
      process.send({ type: "stopped", stats: stats() }, () => process.exit(0));
    }
  });
  process.send({ type: "ready", port, windows });
}

// ------------------------------------------------------------ the parent's handle

/**
 * Forks the proxy: `port` on 127.0.0.1 forwarding to `target` on 127.0.0.1.
 * Resolves { port, windows, stats(), stop() } once it listens. `stop()`
 * resolves the final stats and writes every event to `logs/<label>.json`.
 */
export function startFaultProxy({ port, target, seed, label, logs, horizonMs = 3 * 3_600_000 }) {
  const log = join(logs, `${label}.json`);
  const out = openSync(join(logs, `${label}.out.log`), "a", 0o600);
  const child = fork(
    fileURLToPath(import.meta.url),
    ["--port", String(port), "--target", String(target), "--seed", String(seed), "--label", label, "--log", log, "--horizon", String(horizonMs)],
    { stdio: ["ignore", out, out, "ipc"] },
  );
  closeSync(out);
  const waiters = new Map();
  let failure;
  child.on("message", (m) => {
    if (m.type === "error") {
      failure = m.message;
    }
    waiters.get(m.type)?.(m);
    waiters.delete(m.type);
  });
  const next = (type, timeoutMs = 30_000) =>
    new Promise((done, failed) => {
      const timer = setTimeout(() => failed(new Error(`fault proxy ${label}: no ${type} within ${timeoutMs} ms`)), timeoutMs);
      waiters.set(type, (m) => {
        clearTimeout(timer);
        done(m);
      });
      child.once("exit", (code) => failed(new Error(`fault proxy ${label} exited (${code})`)));
    });
  const ready = next("ready");
  let stopped;
  return ready.then((m) => ({
    port,
    windows: m.windows,
    log,
    failure: () => failure,
    async stats() {
      const reply = next("stats");
      child.send({ cmd: "stats" });
      return (await reply).stats;
    },
    async stop() {
      if (stopped === undefined) {
        const reply = next("stopped");
        child.send({ cmd: "stop" });
        stopped = reply.then((r) => r.stats);
      }
      return stopped;
    },
  }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      port: { type: "string" },
      target: { type: "string" },
      seed: { type: "string" },
      label: { type: "string" },
      log: { type: "string" },
      horizon: { type: "string" },
    },
  });
  runChild({
    port: Number(values.port),
    target: Number(values.target),
    seed: Number(values.seed) >>> 0,
    label: values.label,
    log: values.log,
    horizonMs: Number(values.horizon),
  }).catch((e) => {
    process.send?.({ type: "error", message: e.message });
    process.exit(1);
  });
}

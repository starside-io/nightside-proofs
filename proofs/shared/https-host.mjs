// SPDX-License-Identifier: Apache-2.0 OR MIT
// Test hosts on node:https, bound to 127.0.0.1 on a free port:
//
// - a drop host that passes each request to a @starside-io/nightside-drop
//   handler through its `handle(raw)` interface, the way the package's own
//   dist/serve.js does on node:http, with TLS in front;
// - the same drop host on one port for TLS and plain HTTP together, for a
//   test where the CLI talks to it through its test-only plain HTTP switch;
// - a static host for a fixed allow list of in-memory files.
//
// Each host is stopped by its handle, never by port.

import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:https";
import { connect, createServer as createNetServer } from "node:net";

function listen(server) {
  return new Promise((done, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      done(server.address().port);
    });
  });
}

function stopper(server) {
  return () =>
    new Promise((done) => {
      server.closeAllConnections();
      server.close(() => done());
    });
}

/**
 * The request handler both drop hosts use: each request goes to the drop
 * `current()` returns through its `handle(raw)` interface; 503 until there
 * is one.
 */
function dropHandler(current, { closeEach = false, seen } = {}) {
  return (request, response) => {
    seen?.(`${request.method} ${request.url}`);
    const drop = current();
    if (drop === undefined) {
      response.writeHead(503).end();
      return;
    }
    const headers = request.headersDistinct;
    const length = headers["content-length"];
    const raw = {
      method: request.method ?? "",
      target: request.url ?? "",
      authorization: headers.authorization ?? [],
      contentType: headers["content-type"] ?? [],
      body: request.iterator({ destroyOnReturn: false }),
    };
    if (length?.length === 1 && /^[0-9]+$/.test(length[0])) {
      raw.contentLength = BigInt(length[0]);
    }
    drop.handle(raw).then(
      (out) => {
        const fields = [...out.headers];
        if (closeEach || out.unread || !request.complete) {
          fields.push(["Connection", "close"]);
        }
        response.writeHead(out.status, fields);
        response.end(out.body);
      },
      () => response.writeHead(500).end(),
    );
  };
}

/**
 * Starts listening before the drop exists, because the descriptor names the
 * port. Call `attach(drop)` once the drop is created; until then every
 * request gets 503.
 */
export async function startDropHost(tls) {
  let drop;
  const server = createServer({ cert: tls.certPem, key: tls.keyPem }, dropHandler(() => drop));
  const port = await listen(server);
  return {
    port,
    origin: `https://127.0.0.1:${port}`,
    attach(handler) {
      drop = handler;
    },
    stop: stopper(server),
  };
}

/**
 * One port, two transports, for a test where the libraries speak TLS and
 * the CLI speaks plain HTTP through its --insecure-plain-http-loopback
 * switch to the same `https://127.0.0.1:PORT` address: a connection whose
 * first byte is 0x16 (a TLS handshake record) is piped to a node:https
 * server with the run's certificate, any other to a node:http server, each
 * on its own loopback port. Both serve the same drop, and every answer
 * closes its connection.
 */
export async function startDualDropHost(tls) {
  let drop;
  // One request per connection, as the Rust nightside-drop answers, so a
  // fault proxy in front sees each request on a connection of its own; and
  // a count of every request line, to tell which were sent again.
  const requests = new Map();
  const handler = dropHandler(() => drop, {
    closeEach: true,
    seen: (line) => requests.set(line, (requests.get(line) ?? 0) + 1),
  });
  const secure = createServer({ cert: tls.certPem, key: tls.keyPem }, handler);
  const plain = createHttpServer(handler);
  const securePort = await listen(secure);
  const plainPort = await listen(plain);
  const sockets = new Set();
  const track = (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
    s.on("error", () => s.destroy());
  };
  const server = createNetServer({ allowHalfOpen: true }, (socket) => {
    track(socket);
    socket.once("data", (first) => {
      socket.pause();
      const inner = connect({ host: "127.0.0.1", port: first[0] === 0x16 ? securePort : plainPort, allowHalfOpen: true });
      track(inner);
      // A clean end goes through the pipes; a reset on either side resets the other.
      inner.on("close", (hadError) => hadError && socket.destroy());
      socket.on("close", (hadError) => hadError && inner.destroy());
      inner.write(first);
      socket.pipe(inner);
      inner.pipe(socket);
      socket.resume();
    });
  });
  const port = await listen(server);
  return {
    port,
    origin: `https://127.0.0.1:${port}`,
    attach(handler) {
      drop = handler;
    },
    /** Request lines received since the last call, with their counts; resets the count. */
    takeRequests() {
      const out = new Map(requests);
      requests.clear();
      return out;
    },
    stop: async () => {
      for (const s of sockets) {
        s.destroy();
      }
      await new Promise((done) => server.close(() => done()));
      await stopper(secure)();
      await stopper(plain)();
    },
  };
}

/** Serves `routes` (path to { type, body }) over TLS on 127.0.0.1. */
export async function startStaticHost(tls, routes) {
  const server = createServer({ cert: tls.certPem, key: tls.keyPem }, (request, response) => {
    let path = "";
    try {
      path = new URL(request.url ?? "/", "https://localhost").pathname;
    } catch {
      // stays empty: 404
    }
    const route = request.method === "GET" ? routes.get(path) : undefined;
    if (route === undefined) {
      response.writeHead(404, { "Cache-Control": "no-store" }).end();
      return;
    }
    response.writeHead(200, {
      "Content-Type": route.type,
      "Content-Length": route.body.length,
      "Cache-Control": "no-store",
    });
    response.end(route.body);
  });
  const port = await listen(server);
  return { port, stop: stopper(server) };
}

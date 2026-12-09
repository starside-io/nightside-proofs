// SPDX-License-Identifier: Apache-2.0 OR MIT
// Test hosts on node:https, bound to 127.0.0.1 on a free port:
//
// - a drop host that passes each request to a @starside-io/nightside-drop
//   handler through its `handle(raw)` interface, the way the package's own
//   dist/serve.js does on node:http, with TLS in front;
// - a static host for a fixed allow list of in-memory files.
//
// Each host is stopped by its handle, never by port.

import { createServer } from "node:https";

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
 * Starts listening before the drop exists, because the descriptor names the
 * port. Call `attach(drop)` once the drop is created; until then every
 * request gets 503.
 */
export async function startDropHost(tls) {
  let drop;
  const server = createServer({ cert: tls.certPem, key: tls.keyPem }, (request, response) => {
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
        if (out.unread || !request.complete) {
          fields.push(["Connection", "close"]);
        }
        response.writeHead(out.status, fields);
        response.end(out.body);
      },
      () => response.writeHead(500).end(),
    );
  });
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

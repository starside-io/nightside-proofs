// SPDX-License-Identifier: Apache-2.0 OR MIT
// The browsers proof's scenario. run.mjs starts it in a child node with
// NODE_EXTRA_CA_CERTS set to the run's throwaway CA.
//
// Real TLS on loopback, no fetch wrapper and no plain-http bridge:
//
// - the drop (@starside-io/nightside-drop's createDrop, in this process)
//   listens at https://127.0.0.1:D with the run's certificate, and the
//   descriptor names https://127.0.0.1:D/v1;
// - the page and the form's two files (nightside-form.js and
//   nightside-form.wasm, copied byte for byte from the installed package's
//   dist) are served from https://localhost:P, a different origin, with the
//   SRI integrity the package publishes in dist/nightside-form.json;
// - Node trusts the CA through NODE_EXTRA_CA_CERTS. The browsers do not
//   have the CA installed: each context is opened with Playwright's
//   ignoreHTTPSErrors, which accepts the certificate but still speaks TLS
//   and keeps both origins https (secure contexts, real CORS).
//
// For each browser:
// 1. Fill the message, the sender details and one file, submit, and wait
//    for "sent". Read the message back with @starside-io/nightside
//    (inbox, fetchMessage, open, ack): message, sender details and file
//    equal byte for byte. The drop's store never held the plaintext.
// 2. Every request went to the page's origin or the drop's.
// 3. No cookies, localStorage, sessionStorage, IndexedDB or Cache API
//    entries on any origin.
// 4. With a wrong `fingerprint` attribute the form shows its fingerprint
//    refusal, makes no POST, and the drop holds nothing.
// 5. With a tampered nightside-form.wasm the form shows its integrity
//    failure and makes no POST.

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { initKey, makeCli, makeDescriptor } from "../shared/cli.mjs";
import { startDropHost, startStaticHost } from "../shared/https-host.mjs";
import { readKeyFile } from "../shared/keyfile.mjs";
import { bytesEqual, check, fail, importFrom, runMain, sha256Hex, step } from "../shared/util.mjs";

const { values } = parseArgs({
  options: {
    project: { type: "string" },
    work: { type: "string" },
    tls: { type: "string" },
    cli: { type: "string" },
    browsers: { type: "string" },
  },
});

const MESSAGE = "Meet at the north gate at nine.\nNacht, Nuit, 夜, \u{1F319}\n";
const FROM = "Proof sender, proof at example dot com";

/** The published form files, checked against dist/nightside-form.json. */
function readForm(project) {
  const require = createRequire(join(project, "package.json"));
  const info = JSON.parse(readFileSync(require.resolve("@starside-io/nightside-form/nightside-form.json"), "utf8"));
  const js = readFileSync(require.resolve("@starside-io/nightside-form/nightside-form.js"));
  const wasm = readFileSync(require.resolve("@starside-io/nightside-form/nightside-form.wasm"));
  check(sha256Hex(js) === info.sha256, `nightside-form.js has the published sha256 ${info.sha256}`);
  const integrity = `sha256-${Buffer.from(info.sha256, "hex").toString("base64")}`;
  check(info.integrity === integrity, `the published integrity ${info.integrity} is that sha256`);
  check(sha256Hex(wasm) === info.wasmSha256, `nightside-form.wasm has the published sha256 ${info.wasmSha256}`);
  check(js.includes(Buffer.from(info.wasmSha256)), "the script carries the wasm sha256 it checks");
  return { info, js, wasm };
}

function page({ address, fingerprint, integrity, wasm }) {
  const wasmAttribute = wasm === undefined ? "" : ` wasm="${wasm}"`;
  return Buffer.from(
    `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>nightside-proofs browser form</title>
<script type="module" src="/nightside/nightside-form.js" integrity="${integrity}"></script>
</head>
<body>
<nightside-form to="${address}" fingerprint="${fingerprint}" profile="contact" type="contact/v1"${wasmAttribute}>
  <p>This form needs JavaScript.</p>
</nightside-form>
</body>
</html>
`,
    "utf8",
  );
}

/** Opens `url` in a fresh context, fills and submits the form, returns what happened. */
async function submitForm(browser, url, { message, from, file }) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const requests = [];
  context.on("request", (r) => requests.push({ method: r.method(), url: r.url() }));
  const tab = await context.newPage();
  const consoleErrors = [];
  tab.on("console", (m) => {
    if (m.type() === "error") {
      consoleErrors.push(m.text());
    }
  });
  await tab.goto(url);
  await tab.waitForFunction(() => customElements.get("nightside-form") !== undefined, null, { timeout: 30_000 });
  const form = tab.locator("nightside-form");
  await form.locator('[part="message"]').fill(message);
  await form.locator('[part="from"]').fill(from);
  if (file !== undefined) {
    await form.locator('[part="files"]').setInputFiles(file);
  }
  await form.locator('[part="submit"]').click();
  await tab.waitForFunction(
    () => {
      const state = document.querySelector("nightside-form")?.state;
      return state === "sent" || state === "failed";
    },
    null,
    { timeout: 60_000 },
  );
  const state = await tab.evaluate(() => document.querySelector("nightside-form").state);
  const status = (await form.locator('[part="status"]').textContent())?.trim() ?? "";
  const fields = {
    message: await form.locator('[part="message"]').inputValue(),
    from: await form.locator('[part="from"]').inputValue(),
  };
  return { context, tab, requests, state, status, fields, consoleErrors };
}

function checkOrigins(requests, allowed, label) {
  const origins = new Set();
  const others = [];
  for (const { url } of requests) {
    const scheme = url.slice(0, url.indexOf(":"));
    if (scheme === "data" || scheme === "blob" || scheme === "about") {
      continue;
    }
    const origin = new URL(url).origin;
    origins.add(origin);
    if (!allowed.includes(origin)) {
      others.push(url);
    }
  }
  check(
    others.length === 0,
    `${label}: requests only to ${allowed.join(" and ")} (saw ${[...origins].join(", ")})` +
      (others.length ? `; others: ${others.join(", ")}` : ""),
  );
}

runMain("browsers scenario", async () => {
  const { project, work } = values;
  const [command, ...prefix] = JSON.parse(values.cli);
  const cli = makeCli(command, prefix);
  const tls = {
    certPem: readFileSync(join(values.tls, "cert.pem")),
    keyPem: readFileSync(join(values.tls, "key.pem")),
  };
  const playwright = await import("playwright");
  const browserNames = values.browsers.split(",").filter(Boolean);
  for (const name of browserNames) {
    if (!["chromium", "firefox", "webkit"].includes(name)) {
      fail(`unknown browser ${name}`);
    }
  }

  step("The published form files");
  const form = readForm(project);
  const { defaultStrings } = await importFrom(project, "@starside-io/nightside-form");
  const carrier = await importFrom(project, "@starside-io/nightside/carrier");
  const { open } = await importFrom(project, "@starside-io/nightside/open");
  const dropApi = await importFrom(project, "@starside-io/nightside-drop");

  const dropHost = await startDropHost(tls);
  const routes = new Map();
  const pageHost = await startStaticHost(tls, routes);
  const stops = [dropHost.stop, pageHost.stop];
  try {
    step("Owner key, descriptor with the form hash, drop over TLS");
    const address = `${dropHost.origin}/v1`;
    const pageOrigin = `https://localhost:${pageHost.port}`;
    const key = initKey(cli, join(work, "keys"));
    const descriptor = makeDescriptor(cli, {
      key,
      out: join(work, "descriptor.cbor"),
      address,
      form: form.info.sha256,
    });
    const otherFingerprint = makeDescriptor(cli, {
      key: initKey(cli, join(work, "other-keys")),
      out: join(work, "other-descriptor.cbor"),
      address,
    }).fingerprint;
    const store = dropApi.memoryStore();
    dropHost.attach(await dropApi.createDrop({ descriptor: new Uint8Array(readFileSync(descriptor.path)), store }));
    check(true, `drop at ${address}, page at ${pageOrigin}`);

    const tampered = Buffer.from(form.wasm);
    tampered[tampered.length - 1] ^= 0x01;
    const html = (fingerprint, wasm) =>
      ({ type: "text/html; charset=utf-8", body: page({ address, fingerprint, integrity: form.info.integrity, wasm }) });
    routes.set("/", html(descriptor.fingerprint));
    routes.set("/wrong-fingerprint.html", html(otherFingerprint));
    routes.set("/tampered-wasm.html", html(descriptor.fingerprint, "/nightside/tampered.wasm"));
    routes.set("/nightside/nightside-form.js", { type: "text/javascript", body: form.js });
    routes.set("/nightside/nightside-form.wasm", { type: "application/wasm", body: form.wasm });
    routes.set("/nightside/tampered.wasm", { type: "application/wasm", body: tampered });

    const drop = await carrier.getDescriptor(address, { fingerprint: descriptor.fingerprint });
    const { owner, keys } = readKeyFile(key);
    const plaintext = Buffer.from(MESSAGE, "utf8");

    for (const name of browserNames) {
      const browser = await playwright[name].launch();
      stops.unshift(() => browser.close());
      console.log(`\n   browser: ${name} ${browser.version()}`);
      try {
        step(`${name}: fill, submit, read back`);
        const fileBytes = randomBytes(2048);
        const sent = await submitForm(browser, `${pageOrigin}/`, {
          message: MESSAGE,
          from: FROM,
          file: { name: "evidence.bin", mimeType: "application/octet-stream", buffer: fileBytes },
        });
        check(
          sent.state === "sent" && sent.status === defaultStrings.sent,
          `the form says "${sent.status}" (state ${sent.state})` +
            (sent.consoleErrors.length ? `; console errors: ${sent.consoleErrors.join(" | ")}` : ""),
        );
        check(sent.fields.message === "" && sent.fields.from === "", "the form cleared its fields");
        check(
          sent.requests.some((r) => r.method === "POST" && r.url === `${address}/messages`),
          `the browser posted to ${address}/messages`,
        );
        checkOrigins(sent.requests, [pageOrigin, dropHost.origin], name);

        const storage = await sent.context.storageState({ indexedDB: true });
        const local = await sent.tab.evaluate(async () => ({
          local: localStorage.length,
          session: sessionStorage.length,
          databases: (await indexedDB.databases()).map((d) => d.name),
          caches: await caches.keys(),
          cookie: document.cookie,
        }));
        check(storage.cookies.length === 0 && local.cookie === "", "no cookies on any origin");
        check(
          storage.origins.every((o) => o.localStorage.length === 0 && (o.indexedDB ?? []).length === 0),
          `no localStorage or IndexedDB on any origin (${JSON.stringify(storage.origins)})`,
        );
        check(
          local.local === 0 && local.session === 0 && local.databases.length === 0 && local.caches.length === 0,
          `page origin: localStorage, sessionStorage, IndexedDB and Cache API all empty (${JSON.stringify(local)})`,
        );
        await sent.context.close();

        const held = store.entries().map((e) => Buffer.from(e.value));
        check(
          held.length > 0 && held.every((v) => !v.includes(Buffer.from("north gate")) && !v.includes(fileBytes.subarray(0, 64))),
          "the drop's store holds no plaintext",
        );
        const list = await carrier.inbox(drop, owner, { all: true });
        check(list.entries.length === 1, "the owner's inbox lists one message");
        const envelope = await carrier.fetchMessage(drop, owner, list.entries[0].id);
        const opened = await open(envelope, keys);
        check(bytesEqual(opened.parts[0].bytes, plaintext), "opened: the message equals what was typed, byte for byte");
        check(opened.from === FROM, "opened: the sender details equal what was typed");
        check(
          opened.parts.length === 2 && opened.parts[1].name === "evidence.bin" && bytesEqual(opened.parts[1].bytes, fileBytes),
          "opened: the file equals the one attached, byte for byte, under its name",
        );
        await carrier.ack(drop, owner, [list.entries[0].id]);
        check((await carrier.inbox(drop, owner, { all: true })).entries.length === 0, "acknowledged; the inbox is empty");

        step(`${name}: a wrong fingerprint attribute`);
        const wrong = await submitForm(browser, `${pageOrigin}/wrong-fingerprint.html`, { message: MESSAGE, from: FROM });
        check(
          wrong.state === "failed" && wrong.status === defaultStrings.fingerprint,
          `the form refuses: "${wrong.status}"`,
        );
        check(!wrong.requests.some((r) => r.method === "POST"), "no POST was made");
        check(wrong.fields.message === MESSAGE, "the form kept what was typed");
        checkOrigins(wrong.requests, [pageOrigin, dropHost.origin], `${name}, wrong fingerprint`);
        await wrong.context.close();
        check((await carrier.inbox(drop, owner, { all: true })).entries.length === 0, "the drop holds nothing");

        step(`${name}: a tampered nightside-form.wasm`);
        const bad = await submitForm(browser, `${pageOrigin}/tampered-wasm.html`, { message: MESSAGE, from: FROM });
        check(
          bad.state === "failed" && bad.status === defaultStrings.integrity,
          `the form refuses: "${bad.status}"`,
        );
        check(!bad.requests.some((r) => r.method === "POST"), "no POST was made");
        await bad.context.close();
        check((await carrier.inbox(drop, owner, { all: true })).entries.length === 0, "the drop holds nothing");
      } finally {
        await browser.close();
        stops.shift();
      }
    }
  } finally {
    for (const stop of stops) {
      await stop();
    }
  }
});

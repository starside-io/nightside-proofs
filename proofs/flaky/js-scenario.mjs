// SPDX-License-Identifier: Apache-2.0 OR MIT
// The flaky proof's JavaScript path. run.mjs starts it in a child node with
// NODE_EXTRA_CA_CERTS set to the run's throwaway CA; every library is
// imported from the clean project run.mjs installed, never from here.
//
// 1. The CLI makes the owner key and a descriptor whose address is the
//    fault proxy; @starside-io/nightside-drop's createDrop, over its
//    fileStore, serves it in this process behind that proxy, on one port
//    for TLS (the libraries) and plain HTTP (the CLI's test switch).
// 2. Upload: sealStream over a seeded sized stream, createUpload, and
//    send() again after every failure (one is forced with an abort at a
//    seeded point, the rest are the proxy's): one id throughout, one
//    message on the drop, WebAssembly memory under 8 MiB.
// 3. The store holds none of the sample windows.
// 4. Read: readMessage through a second proxy, the part streamed chunk by
//    chunk and hashed, read again from the start after a failure: SHA-256
//    and size equal to the source, WebAssembly memory under 8 MiB; ack.
// 5. Cross checks through the proxy: uploaded with the library, read with
//    `nightside inbox`; sent with `nightside send` (resumed until done),
//    read with readMessage.
//
// CLI runs here are asynchronous: the drop runs in this process, so a
// synchronous child would stop it from answering.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { initKey, makeCli } from "../shared/cli.mjs";
import { mulberry32, startFaultProxy } from "../shared/fault-proxy.mjs";
import { startDualDropHost } from "../shared/https-host.mjs";
import { readKeyFile } from "../shared/keyfile.mjs";
import { freePort, sleep } from "../shared/services.mjs";
import { bytesEqual, check, fail, importFrom, runMain, step } from "../shared/util.mjs";
import { hashFile, messageLimit, MiB, searchTree, seededBytes, writeSource } from "./data.mjs";
import { startMeasured } from "./measure.mjs";

const { values } = parseArgs({
  options: {
    project: { type: "string" },
    work: { type: "string" },
    logs: { type: "string" },
    tls: { type: "string" },
    cli: { type: "string" },
    seed: { type: "string" },
    size: { type: "string" },
    "cross-size": { type: "string" },
  },
});

const WASM_BOUND = 8 * MiB; // packages/js README, "Memory"
const RETRY = { retries: 2, delay: 200 }; // low, so the proxy's faults reach the caller
const MAX_ATTEMPTS = 40;
const summary = [];

/** Requests the drop received more than once, from a host's request counts. */
function sentAgain(requests) {
  let chunkPuts = 0;
  let chunkGets = 0;
  let all = 0;
  for (const [line, n] of requests) {
    if (n > 1) {
      all += n - 1;
      if (/^PUT \S+\/uploads\//.test(line)) {
        chunkPuts += n - 1;
      } else if (/^GET \S+\/messages\/[a-z2-7]{52}\/\d+\/\d+$/.test(line)) {
        chunkGets += n - 1;
      }
    }
  }
  return { chunkPuts, chunkGets, all };
}

/** Runs `fn` until it resolves, at most `max` times, 2 s apart. Returns [value, failures]. */
async function again(what, max, fn) {
  let failures = 0;
  for (let i = 1; i <= max; i++) {
    try {
      return [await fn(i), failures];
    } catch (e) {
      failures += 1;
      console.log(`  ${what}: attempt ${i} failed: ${e?.code ?? ""} ${e?.message ?? e}`.replace(/\s+/g, " "));
      await sleep(2000);
    }
  }
  fail(`${what}: gave up after ${max} attempts`);
}

/** A sized stream of `size` seeded bytes, hashing what it yields. */
function sizedStream(seed, size, label, name) {
  const hash = createHash("sha256");
  async function* pieces() {
    for (const piece of seededBytes(seed, size, label)) {
      hash.update(piece);
      yield new Uint8Array(piece);
    }
  }
  return { file: { name, size, stream: pieces() }, digest: () => hash.digest("hex") };
}

/** The SHA-256 the seeded source of `size` under `label` has, without keeping it. */
function seededDigest(seed, size, label) {
  const hash = createHash("sha256");
  for (const piece of seededBytes(seed, size, label)) {
    hash.update(piece);
  }
  return hash.digest("hex");
}

runMain("flaky JavaScript scenario", async () => {
  const { project, work, logs } = values;
  const seed = Number(values.seed);
  const size = Number(values.size);
  const crossSize = Number(values["cross-size"]);
  const [command, ...prefix] = JSON.parse(values.cli);
  const cli = makeCli(command, prefix);
  const tls = { certPem: readFileSync(join(values.tls, "cert.pem")), keyPem: readFileSync(join(values.tls, "key.pem")) };

  const uploadApi = await importFrom(project, "@starside-io/nightside/upload");
  const openApi = await importFrom(project, "@starside-io/nightside/open");
  const carrier = await importFrom(project, "@starside-io/nightside-carrier-http");
  const dropApi = await importFrom(project, "@starside-io/nightside-drop");
  const { fileStore } = await importFrom(project, "@starside-io/nightside-drop/file-store");
  const wasmGlue = (which) =>
    pathToFileURL(join(project, "node_modules", "@starside-io", "nightside", "dist", "wasm", which, "nightside_wasm.js")).href;
  /** The linear memory of the module the library loaded (a module's memory only grows). */
  const memoryOf = async (which) => {
    const glue = await import(wasmGlue(which));
    const exports = await glue.default();
    return () => exports.memory.buffer.byteLength;
  };

  step("Owner key, descriptor, the JS drop behind the fault proxy");
  const key = initKey(cli, join(work, "keys"));
  const { owner, keys } = readKeyFile(key);
  const host = await startDualDropHost(tls);
  const proxyPort = await freePort();
  const address = `https://127.0.0.1:${proxyPort}/v1`;
  const descriptor = join(work, "descriptor.cbor");
  cli.text([
    "descriptor", "--key", key, "--out", descriptor, "--carrier", `http=${address}`,
    "--limit-compact", "262144", "--limit-message", String(messageLimit(Math.max(size, crossSize))),
    "--accept", "contact/v1", "--profile", "contact",
  ]);
  const fingerprint = cli.text(["fingerprint", descriptor]).trim();
  const storeDir = join(work, "js-store");
  const drop = await dropApi.createDrop({
    descriptor: new Uint8Array(readFileSync(descriptor)),
    store: fileStore(storeDir, { quota: 4 * Math.max(size, crossSize) + 64 * MiB }),
  });
  host.attach(drop);
  const proxies = [];
  const proxy = async (label) => {
    const p = await startFaultProxy({ port: proxyPort, target: host.port, seed, label, logs });
    proxies.push(p);
    return p;
  };
  try {
    check(true, `createDrop over fileStore on 127.0.0.1:${host.port}, behind the fault proxy at ${address}`);

    // ---------------------------------------------------------- upload
    step(`Upload ${size / MiB} MiB with sealStream and createUpload, send() again after failures`);
    const sendProxy = await proxy("js-send");
    const [d] = await again("getDescriptor", 20, () => carrier.getDescriptor(address, { fingerprint }));
    check(d.fingerprint === fingerprint, "getDescriptor verified the pinned fingerprint through the proxy");
    const source = sizedStream(seed, size, "js-source", "large.bin");
    const text = `flaky proof, JavaScript path, seed ${seed}\n`;
    const stream = await uploadApi.sealStream(d, { message: text, files: [source.file], fingerprint });
    check(stream.idText.length === 52, `sealStream: envelope id ${stream.idText}, ${stream.size} bytes`);
    const senderMemory = await memoryOf("sender");
    let senderPeak = senderMemory();
    let progress = { sentBytes: 0, totalBytes: 1 };
    const onProgress = (p) => {
      progress = p;
      senderPeak = Math.max(senderPeak, senderMemory());
    };
    const upload = await uploadApi.createUpload(d, stream, { ...RETRY, onProgress });
    check(upload.idText === stream.idText, "createUpload keeps the id");
    const abortAt = 0.2 + mulberry32((seed ^ 0x61626f72) >>> 0)() * 0.4;
    let forced = false;
    const t0 = Date.now();
    const [sent, uploadFailures] = await again("upload.send()", MAX_ATTEMPTS, async (attempt) => {
      const controller = new AbortController();
      let timer;
      if (attempt === 1) {
        timer = setInterval(() => {
          if (progress.sentBytes >= abortAt * progress.totalBytes) {
            forced = true;
            controller.abort(new Error(`forced abort at ${Math.round(abortAt * 100)}%`));
            clearInterval(timer);
          }
        }, 20);
      }
      try {
        const r = await upload.send({ ...RETRY, onProgress, signal: controller.signal });
        check(r.idText === stream.idText, `send() attempt ${attempt} committed the same id ${r.idText}`);
        return r;
      } finally {
        clearInterval(timer);
      }
    });
    senderPeak = Math.max(senderPeak, senderMemory());
    check(forced && uploadFailures >= 1, `send() failed ${uploadFailures} time(s) (one forced abort) and was called again until done`);
    check(source.digest() === seededDigest(seed, size, "js-source"), "the stream yielded exactly the seeded source");
    const sendStats = await sendProxy.stop();
    const sendAgain = sentAgain(host.takeRequests());
    summary.push(`JS upload: ${uploadFailures + 1} send() calls, ${((Date.now() - t0) / 1000).toFixed(1)} s, ${sendStats.connections} connections, ${sendStats.faultsInjected} faults injected, ${sendAgain.chunkPuts} chunk PUTs sent again (${sendAgain.all} requests in all), sender WebAssembly memory ${(senderPeak / MiB).toFixed(1)} MiB`);
    check(senderPeak < WASM_BOUND, `sender WebAssembly memory ${(senderPeak / MiB).toFixed(1)} MiB < 8 MiB`);
    check(bytesEqual(sent.id, stream.id), "the committed id is the sealed one");

    // ---------------------------------------------------------- store
    step("The JS drop's store holds no plaintext");
    const windows = writeSource(null, size, seed, { label: "js-source" }).windows;
    const scan = searchTree(storeDir, [...windows.map((w) => w.bytes), Buffer.from(text)]);
    check(scan.hits.length === 0, `none of ${windows.length} sample windows, nor the text, is in the store (${scan.files} files, ${scan.bytes} bytes)`);

    // ---------------------------------------------------------- read
    step("Owner: readMessage chunk by chunk through a second fault proxy");
    const readProxy = await proxy("js-read");
    const [listing] = await again("inbox", 20, () => carrier.inbox(d, owner, { all: true }));
    check(listing.entries.length === 1 && listing.entries[0].idText === stream.idText, "the drop lists exactly one message, the sent id");
    const ownerMemory = { peak: 0, read: undefined };
    const t1 = Date.now();
    const [got, readFailures] = await again("readMessage", MAX_ATTEMPTS, async () => {
      const m = await openApi.readMessage(d, owner, stream.id, keys, RETRY);
      ownerMemory.read ??= await memoryOf("owner");
      try {
        const out = {};
        for (const info of m.parts) {
          const reader = await m.readPart(info.part);
          const hash = createHash("sha256");
          const bytes = [];
          let length = 0;
          for await (const piece of reader.stream()) {
            hash.update(piece);
            length += piece.length;
            if (info.kind === "text") {
              bytes.push(Buffer.from(piece));
            }
            ownerMemory.peak = Math.max(ownerMemory.peak, ownerMemory.read());
          }
          out[info.kind] = { sha256: hash.digest("hex"), length, text: Buffer.concat(bytes).toString("utf8") };
        }
        return out;
      } finally {
        m.close();
      }
    });
    check(got.file.length === size, `the file part is ${got.file.length} bytes, as the source`);
    check(got.file.sha256 === seededDigest(seed, size, "js-source"), "the file part's SHA-256 equals the source's");
    check(got.text.text === text, "the message text equals byte for byte");
    check(ownerMemory.peak < WASM_BOUND, `owner WebAssembly memory ${(ownerMemory.peak / MiB).toFixed(1)} MiB < 8 MiB`);
    await again("ack", 20, () => carrier.ack(d, owner, [stream.id]));
    const [empty] = await again("inbox", 20, () => carrier.inbox(d, owner, { all: true }));
    check(empty.entries.length === 0, "after the ack the inbox is empty");
    const readStats = await readProxy.stop();
    const readAgain = sentAgain(host.takeRequests());
    summary.push(`JS read: ${readFailures + 1} readMessage calls, ${((Date.now() - t1) / 1000).toFixed(1)} s, ${readStats.connections} connections, ${readStats.faultsInjected} faults injected, ${readAgain.chunkGets} chunk GETs sent again (${readAgain.all} requests in all), owner WebAssembly memory ${(ownerMemory.peak / MiB).toFixed(1)} MiB`);

    // ---------------------------------------------------------- cross checks
    const crossProxy = await proxy("js-cross");
    step(`Cross check: ${crossSize / MiB} MiB uploaded by the library, read by nightside inbox`);
    const a = sizedStream(seed, crossSize, "cross-a", "a.bin");
    const aStream = await uploadApi.sealStream(d, { message: "cross a\n", files: [a.file], fingerprint });
    const aUpload = await uploadApi.createUpload(d, aStream, RETRY);
    const [aSent] = await again("upload.send() (cross a)", MAX_ATTEMPTS, () => aUpload.send(RETRY));
    check(aSent.idText === aStream.idText, `committed ${aSent.idText}`);
    const inboxDir = join(work, "cli-inbox");
    await again("nightside inbox (cross a)", MAX_ATTEMPTS, async () => {
      const r = await startMeasured(command, [...prefix, "inbox", "--at", address, "--key", key, "--out-dir", inboxDir, "--insecure-plain-http-loopback"]).done;
      if (r.status !== 0 || !existsSync(join(inboxDir, aStream.idText, "part-2"))) {
        throw new Error(r.stderr.split("\n").filter((l) => l.startsWith("nightside: ") && !/ing \d+ of/.test(l)).at(-1));
      }
    });
    const aGot = hashFile(join(inboxDir, aStream.idText, "part-2"));
    check(aGot.size === crossSize && aGot.sha256 === seededDigest(seed, crossSize, "cross-a"), "nightside inbox read the library's upload byte for byte");
    rmSync(inboxDir, { recursive: true });

    step(`Cross check: ${crossSize / MiB} MiB sent by nightside send, read by readMessage`);
    const bFile = join(work, "b.bin");
    const b = writeSource(bFile, crossSize, seed, { label: "cross-b" });
    const msgFile = join(work, "b.txt");
    writeFileSync(msgFile, "cross b\n");
    const stateDir = join(work, "cli-state");
    let bId;
    await again("nightside send (cross b)", MAX_ATTEMPTS, async () => {
      const args = bId === undefined
        ? ["send", "--to", address, "--fingerprint", fingerprint, "--message", msgFile, "--file", bFile, "--state-dir", stateDir, "--insecure-plain-http-loopback"]
        : ["send", "--resume", bId, "--state-dir", stateDir, "--insecure-plain-http-loopback"];
      const r = await startMeasured(command, [...prefix, ...args]).done;
      bId ??= /sealed message ([a-z2-7]{52}) /.exec(r.stderr)?.[1];
      if (r.status !== 0) {
        throw new Error(r.stderr.split("\n").filter((l) => l.startsWith("nightside: ") && !/ing \d+ of/.test(l)).at(-1));
      }
      check(r.stdout.trim() === bId, `nightside send committed ${bId}`);
    });
    rmSync(bFile);
    const [bGot] = await again("readMessage (cross b)", MAX_ATTEMPTS, async () => {
      const m = await openApi.readMessage(d, owner, bId, keys, RETRY);
      try {
        const reader = await m.readPart(2);
        const hash = createHash("sha256");
        let length = 0;
        for await (const piece of reader.stream()) {
          hash.update(piece);
          length += piece.length;
        }
        return { sha256: hash.digest("hex"), length };
      } finally {
        m.close();
      }
    });
    check(bGot.length === crossSize && bGot.sha256 === b.sha256, "readMessage read the CLI's upload byte for byte");
    const [bList] = await again("inbox (cross b)", 20, () => carrier.inbox(d, owner, { all: true }));
    const bEntry = bList.entries.find((e) => e.idText === bId);
    check(bList.entries.length === 1 && bEntry !== undefined, "the drop lists exactly the CLI's message");
    await again("ack (cross b)", 20, () => carrier.ack(d, owner, [bEntry.id]));
    const crossStats = await crossProxy.stop();
    const crossAgain = sentAgain(host.takeRequests());
    summary.push(`JS cross checks: ${crossStats.connections} connections, ${crossStats.faultsInjected} faults injected, ${crossAgain.all} requests sent again`);
  } finally {
    for (const p of proxies) {
      await p.stop();
    }
    await host.stop();
    rmSync(storeDir, { recursive: true, force: true });
    writeFileSync(join(work, "summary.json"), JSON.stringify(summary));
  }
});

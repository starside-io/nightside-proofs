// SPDX-License-Identifier: Apache-2.0 OR MIT
// The reply proof's JavaScript path. run.mjs starts it in a child node with
// NODE_EXTRA_CA_CERTS set to the run's CA; every library is imported from
// the clean project run.mjs installed.
//
// 1. Its own DNS over HTTPS stand-in, the owner's key and descriptor from
//    the CLI, the record `nightside descriptor --print-dns` printed, and
//    @starside-io/nightside-drop's createDrop over fileStore in this
//    process, on one port for TLS (the libraries) and plain HTTP (the CLI's
//    test switch).
// 2. The library loop: resolve("tips@example.test", { doh }), seal with a
//    receipt, send, checkReceipt (held); the owner with the library: inbox,
//    fetchMessage, open, sealReply, postReply, ack; checkReceipt
//    (acknowledged, the reply verified and equal byte for byte).
// 3. Cross checks: sent by the library and answered by the CLI, read by
//    checkReceipt; sent by the CLI and answered by the library, read by
//    `nightside receipt`.
//
// CLI runs here are asynchronous: the drop runs in this process. The
// phrase is never printed.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { initKey, makeCli } from "../shared/cli.mjs";
import { parseTxtLine, startDoh } from "../shared/doh.mjs";
import { startDualDropHost } from "../shared/https-host.mjs";
import { readKeyFile } from "../shared/keyfile.mjs";
import { bytesEqual, check, fail, importFrom, runMain, step } from "../shared/util.mjs";
import { mask, needlesOf, phraseFrom } from "./phrase.mjs";

const { values } = parseArgs({
  options: {
    project: { type: "string" },
    work: { type: "string" },
    logs: { type: "string" },
    tls: { type: "string" },
    cli: { type: "string" },
  },
});

const ADDRESS = "tips@example.test";
const RECORD_NAME = "tips._nightside.example.test";
const TEST = "--insecure-plain-http-loopback";
const secrets = [];
const hide = (text) => secrets.reduce((t, p) => mask(t, p), String(text));

/** Runs the CLI without blocking this process (the drop is in it). */
function cliAsync(command, args, { input, cwd } = {}) {
  return new Promise((done) => {
    const child = spawn(command, args, { cwd, stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.stdin.end(input ?? "");
    child.on("close", (status) => done({ status, out, err }));
  });
}

runMain("reply JavaScript scenario", async () => {
  const { project, work, logs } = values;
  const [command, ...prefix] = JSON.parse(values.cli);
  const cli = makeCli(command, prefix);
  const nightside = (args, options) => cliAsync(command, [...prefix, ...args], options);
  const show = (r) => hide(`exit ${r.status}; ${r.err.trim().split("\n").filter((l) => !/warning: --insecure/.test(l)).at(-1) ?? ""}`);
  const tls = { certPem: readFileSync(join(values.tls, "cert.pem")), keyPem: readFileSync(join(values.tls, "key.pem")) };

  const { resolve } = await importFrom(project, "@starside-io/nightside/discovery");
  const { seal, send } = await importFrom(project, "@starside-io/nightside/seal");
  const carrier = await importFrom(project, "@starside-io/nightside/carrier");
  const { open, sealReply } = await importFrom(project, "@starside-io/nightside/open");
  const dropApi = await importFrom(project, "@starside-io/nightside-drop");
  const { fileStore } = await importFrom(project, "@starside-io/nightside-drop/file-store");

  step("Owner: key, descriptor, the printed record, the JS drop on 127.0.0.1");
  const doh = await startDoh({ tlsDir: values.tls, logs, label: "doh-js" });
  const host = await startDualDropHost(tls);
  const storeDir = join(work, "js-store");
  try {
    const key = initKey(cli, join(work, "keys"));
    const { owner, keys } = readKeyFile(key);
    const dropUrl = `https://127.0.0.1:${host.port}/v1`;
    const descriptor = join(work, "descriptor.cbor");
    cli.text([
      "descriptor", "--key", key, "--out", descriptor, "--carrier", `http=${dropUrl}`,
      "--limit-compact", "262144", "--limit-message", "1000000", "--accept", "tip/v1", "--profile", "tip",
    ]);
    const fingerprint = cli.text(["fingerprint", descriptor]).trim();
    const line = cli.text(["descriptor", "--print-dns", descriptor]).trim();
    const record = parseTxtLine(line.replace(/^LOCAL\._nightside\.DOMAIN\./, `${RECORD_NAME}.`));
    await doh.setZone({ records: { [RECORD_NAME]: [record.strings] } });
    host.attach(await dropApi.createDrop({ descriptor: new Uint8Array(readFileSync(descriptor)), store: fileStore(storeDir) }));
    check(true, `the record points to ${dropUrl}; createDrop over fileStore serves it`);

    const resolveAddress = async () => {
      const r = await resolve(ADDRESS, { doh: doh.url });
      check(r.drop.fingerprint === fingerprint, `resolve("${ADDRESS}", { doh }) verified the descriptor against the record's k`);
      return r;
    };
    const ownerReads = async (sentId, answer, answerFile) => {
      const page = await carrier.inbox(drop, owner, { all: true });
      const entry = page.entries.find((e) => e.idText === sentId);
      check(entry !== undefined, `the owner's inbox lists ${sentId}`);
      const opened = await open(await carrier.fetchMessage(drop, owner, entry.id), keys);
      check(opened.canReply === true && opened.replyTarget !== undefined, "open: the message can be answered (replyTarget)");
      const reply = await sealReply(drop, owner, opened.replyTarget, { message: answer, files: [{ name: "answer.bin", bytes: answerFile }] });
      await carrier.postReply(drop, owner, reply);
      await carrier.ack(drop, owner, [entry.id]);
      check(true, "sealReply, postReply and ack");
      return opened;
    };

    // ---------------------------------------------------------- library loop
    step(`Library: resolve, seal with a receipt, send, checkReceipt`);
    await doh.clear();
    const { drop, to } = await resolveAddress();
    const asked = await doh.log();
    check(asked.length === 1 && asked[0].qname === RECORD_NAME && asked[0].qtype === "TXT" && asked[0].transport === "tls", "one TXT query for the record, over TLS, and nothing else");
    check(asked[0].method === "POST" && asked[0].id === 0, "POST, message id 0");
    const message = `library tip, ${randomBytes(12).toString("hex")}`;
    const fileBytes = new Uint8Array(randomBytes(1024));
    const sealed = await seal(drop, { message, files: [{ name: "evidence.bin", bytes: fileBytes }] });
    check(sealed.receipt !== undefined, "seal drew a receipt for the tip profile");
    const words = sealed.receipt.words();
    secrets.push(words);
    check(!String(sealed.receipt).includes(words) && !JSON.stringify(sealed.receipt).includes(words), "String() and JSON of the phrase do not show the words");
    const sent = await send(drop, sealed, { to });
    check(/^[a-z2-7]{52}$/.test(sent.idText), `send committed ${sent.idText}`);
    const held = await carrier.checkReceipt(drop, words);
    check(held.status === "held" && held.reply === undefined, `checkReceipt: ${held.status}`);
    const answer = `library answer, ${randomBytes(12).toString("hex")}`;
    const answerFile = new Uint8Array(randomBytes(900));
    const opened = await ownerReads(sent.idText, answer, answerFile);
    check(opened.body === 1 && bytesEqual(opened.parts[0].bytes, Buffer.from(message)) && bytesEqual(opened.parts[1].bytes, fileBytes), "open: the message and file equal byte for byte");
    const done = await carrier.checkReceipt(drop, words);
    check(done.status === "acknowledged", `checkReceipt: ${done.status}`);
    check(bytesEqual(done.reply.parts[0].bytes, Buffer.from(answer)) && bytesEqual(done.reply.parts[1].bytes, answerFile), "the reply, verified and opened, equals the answer byte for byte");

    // ---------------------------------------------------------- cross 1
    step("Cross check: sent by the library, answered by the CLI, read by checkReceipt");
    const b = await resolveAddress();
    const sealedB = await seal(b.drop, { message: "cross one" });
    const wordsB = sealedB.receipt.words();
    secrets.push(wordsB);
    const sentB = await send(b.drop, sealedB, { to: b.to });
    const inboxDir = join(work, "cli-inbox");
    const inbox = await nightside(["inbox", "--at", ADDRESS, "--doh", doh.url, "--key", key, "--out-dir", inboxDir, TEST]);
    check(inbox.status === 0, `nightside inbox (${show(inbox)})`);
    const cliAnswer = `cli answer, ${randomBytes(12).toString("hex")}\n`;
    writeFileSync(join(work, "cli-answer.txt"), cliAnswer);
    const replied = await nightside(["reply", "--at", ADDRESS, "--doh", doh.url, "--key", key, "--to-message", join(inboxDir, sentB.idText), "--message", join(work, "cli-answer.txt"), TEST]);
    check(replied.status === 0, `nightside reply (${show(replied)})`);
    const crossOne = await carrier.checkReceipt(b.drop, wordsB);
    check(crossOne.status === "acknowledged" && bytesEqual(crossOne.reply.parts[0].bytes, Buffer.from(cliAnswer)), "checkReceipt read the CLI's reply, verified, byte for byte");

    // ---------------------------------------------------------- cross 2
    step("Cross check: sent by the CLI, answered by the library, read by nightside receipt");
    const sender = join(work, "cli-sender");
    mkdirSync(sender, { mode: 0o700 });
    writeFileSync(join(sender, "message.txt"), "cross two\n");
    const sentC = await nightside(["send", "--to", ADDRESS, "--doh", doh.url, "--message", "message.txt", TEST], { cwd: sender });
    const wordsC = phraseFrom(sentC.err);
    if (wordsC !== undefined) {
      secrets.push(wordsC);
    }
    check(sentC.status === 0 && wordsC !== undefined, `nightside send printed an id and ten words (${show(sentC)})`);
    const libAnswer = `library answer two, ${randomBytes(12).toString("hex")}`;
    const libFile = new Uint8Array(randomBytes(700));
    await ownerReads(sentC.out.trim(), libAnswer, libFile);
    const later = join(work, "cli-later");
    mkdirSync(later, { mode: 0o700 });
    const got = await nightside(["receipt", "--at", ADDRESS, "--doh", doh.url, "--out-dir", "reply", TEST], { cwd: later, input: `${wordsC}\n` });
    check(got.status === 0 && got.out.startsWith("status: acknowledged\n"), `nightside receipt: acknowledged (${show(got)})`);
    check(
      bytesEqual(readFileSync(join(later, "reply", "part-1")), Buffer.from(libAnswer)) && bytesEqual(readFileSync(join(later, "reply", "part-2")), libFile),
      "nightside receipt read the library's reply, verified, byte for byte",
    );

    step("The JS drop's store");
    const { filesUnder } = await import("../flaky/data.mjs");
    const hits = [];
    for (const file of filesUnder(storeDir)) {
      const content = readFileSync(file);
      for (const phrase of secrets) {
        for (const n of needlesOf(phrase)) {
          if (content.includes(n.bytes) || file.includes(n.bytes.toString("latin1"))) {
            hits.push(`${n.what} in ${file.slice(storeDir.length)}`);
          }
        }
      }
    }
    check(hits.length === 0, `no stored file holds any of the three phrases or their tokens (${hits.join(", ") || "none"})`);
  } catch (e) {
    fail(hide(e?.message ?? e));
  } finally {
    await host.stop();
    await doh.stop();
  }
});

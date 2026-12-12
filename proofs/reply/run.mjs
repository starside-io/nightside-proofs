// SPDX-License-Identifier: Apache-2.0 OR MIT
// The reply proof:
//
//   node proofs/reply/run.mjs [--version X] [--paths rust,js]
//
// A sender who knows only `tips@example.test` sends a message and later
// reads the owner's answer, where the domain has no website at all: only a
// DNS TXT record that points at a drop on another origin.
//
// 1. Tools: the CLI from npm, the drop as the published image (else cargo
//    install, reported), the run's throwaway CA, and the DNS over HTTPS
//    stand-in (proofs/shared/doh.mjs) on 127.0.0.1, which answers only for
//    example.test (a reserved name) and forwards nothing.
// 2. The owner: `nightside init`, a descriptor whose only address is the
//    drop on 127.0.0.1, `nightside descriptor --print-dns`, and that very
//    line published in the stand-in's zone as tips._nightside.example.test.
//    Nothing answers for example.test itself.
// 3. The sender, in its own folder: `nightside send --to tips@example.test
//    --doh URL` with a random message and file, the ten words read from
//    standard error (and never printed); `nightside receipt` says held.
// 4. The owner: `nightside inbox`, then `nightside reply` with a random
//    answer and file.
// 5. A fresh sender folder with nothing but the words and the address:
//    `nightside receipt` says acknowledged and writes the reply, byte for
//    byte. One word changed gets nothing known; a second reply is refused.
// 6. The phrase and the token are in nothing the sender left and nothing
//    the drop stored, and no stored file holds the envelope id.
// 7. Trust and failure cases against the same rig: a record whose k is
//    another owner's, a --fingerprint pin that differs from the record, no
//    --doh, two v=ns1 records, no record, SERVFAIL, and a key address with
//    no DNS at all.
//
// JavaScript path: proofs/reply/js-scenario.mjs, in a child node.
//
// The one test-only setting: the CLI trusts only its bundled roots, so it
// reaches the stand-in and the drop through its documented switch
// --insecure-plain-http-loopback (plain HTTP to a loopback host, refused
// for any other). The libraries use TLS with the run's CA.
//
// Rehearsal switches, never set by a workflow: NIGHTSIDE_PROOFS_DEV_BIN_DIR
// and NIGHTSIDE_PROOFS_DEV_JS_DIR, as in the flaky proof.

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { cliFor, DEV_BIN_DIR_VARIABLE, devBinDir, initKey, makeCli } from "../shared/cli.mjs";
import { parseTxtLine, startDoh } from "../shared/doh.mjs";
import { freePort, getDrop, startDrop, waitFor } from "../shared/services.mjs";
import { makeLoopbackCertificates } from "../shared/tls.mjs";
import {
  bytesEqual,
  check,
  checkOnlyScope,
  fail,
  importFrom,
  installedVersion,
  installProject,
  npm,
  run,
  runMain,
  step,
  versionUnderTest,
  workDir,
} from "../shared/util.mjs";
import { filesUnder } from "../flaky/data.mjs";
import { fromBase32, mask, needlesOf, oneWordChanged, phraseFrom } from "./phrase.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    paths: { type: "string", default: "rust,js" },
  },
});

export const ADDRESS = "tips@example.test";
export const RECORD_NAME = "tips._nightside.example.test";
const DEV_JS_DIR_VARIABLE = "NIGHTSIDE_PROOFS_DEV_JS_DIR";
const LIBRARIES = [
  "@starside-io/nightside",
  "@starside-io/nightside-carrier-http",
  "@starside-io/nightside-drop",
  "@starside-io/nightside-form",
];
const TEST = "--insecure-plain-http-loopback";

function atLeast04(version) {
  const [major, minor] = version.split(".").map(Number);
  return major > 0 || minor >= 4;
}

const cleanups = [];
const results = [];
let rehearsal = false;
let secret; // the phrase of the main message, masked out of everything printed

runMain("reply", async () => {
  try {
    await main();
  } finally {
    for (const cleanup of cleanups.reverse()) {
      try {
        await cleanup();
      } catch (e) {
        console.error(`  cleanup failed: ${mask(e?.message ?? e, secret)}`);
      }
    }
    if (results.length > 0) {
      console.log("\n== Cases");
      for (const line of results) {
        console.log(`  ${line}`);
      }
    }
    if (rehearsal) {
      console.log("\nREHEARSAL: this run used a developer switch. It proves nothing about the published packages.");
    }
  }
});

/** Searches every file under `dir` (names and contents) for each needle. */
function searchFiles(dir, needles) {
  const hits = [];
  for (const file of filesUnder(dir)) {
    const content = readFileSync(file);
    for (const n of needles) {
      if (content.includes(n.bytes) || file.includes(n.bytes.toString("latin1"))) {
        hits.push(`${n.what} in ${file.slice(dir.length)}`);
      }
    }
  }
  return hits;
}

async function main() {
  const version = versionUnderTest(values.version);
  const devDir = devBinDir();
  const devJs = process.env[DEV_JS_DIR_VARIABLE] || undefined;
  rehearsal = devDir !== undefined || devJs !== undefined;
  if (devDir === undefined && !atLeast04(version)) {
    fail(`the reply proof needs Nightside 0.4 or later; ${version} has no receipts and no name addresses`);
  }
  const paths = new Set(values.paths.split(","));
  const work = workDir("reply");
  const logs = join(work, "logs");
  mkdirSync(logs, { mode: 0o700 });
  console.log(`node ${process.version} on ${process.platform}-${process.arch}\nversion under test: ${version}\nworking folder: ${work}`);
  if (devDir !== undefined) {
    console.log(`\nREHEARSAL: ${DEV_BIN_DIR_VARIABLE}=${devDir}; the published CLI and drop are not used`);
  }
  if (devJs !== undefined) {
    console.log(`\nREHEARSAL: ${DEV_JS_DIR_VARIABLE}=${devJs}; the published libraries are not used`);
  }

  step("Tools, the run's CA, and the DNS over HTTPS stand-in");
  let cli = devDir !== undefined ? makeCli(join(devDir, "nightside")) : cliFor(undefined, work, version);
  if (devDir === undefined) {
    const { findBinary } = await importFrom(join(work, "cli"), "@starside-io/nightside-cli");
    const found = findBinary();
    if (!found.ok) {
      fail(`@starside-io/nightside-cli findBinary: ${found.message}`);
    }
    cli = makeCli(found.path);
  }
  const cliVersion = cli.text(["--version"]).trim();
  console.log(`  nightside: ${cli.describe} (${cliVersion})`);
  if (devDir === undefined) {
    check(cliVersion === `nightside ${version}`, `the CLI is ${version}`);
  }
  const tls = makeLoopbackCertificates();
  const tlsDir = join(work, "tls");
  mkdirSync(tlsDir, { mode: 0o700 });
  writeFileSync(join(tlsDir, "ca.pem"), tls.caPem);
  writeFileSync(join(tlsDir, "cert.pem"), tls.certPem);
  writeFileSync(join(tlsDir, "key.pem"), tls.keyPem, { mode: 0o600 });
  const doh = await startDoh({ tlsDir, logs, label: "doh" });
  cleanups.push(() => doh.stop());
  check(true, `DNS over HTTPS stand-in on 127.0.0.1:${doh.port} (TLS with the run's CA, and plain HTTP)`);

  if (paths.has("rust")) {
    await rustPath({ version, devDir, cli, doh, work, logs });
  }
  if (paths.has("js")) {
    await jsPath({ version, devJs, cli, work, logs, tlsDir });
  }
}

// ------------------------------------------------------------ the Rust path

async function rustPath({ version, devDir, cli, doh, work, logs }) {
  const sh = (args, { input, cwd } = {}) => {
    const [command, prefix] = cli.spec;
    const r = run(command, [...prefix, ...args], {
      cwd,
      input,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
    return { status: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
  };
  const show = (r) => mask(`exit ${r.status}; ${r.err.trim().split("\n").filter((l) => !/warning: --insecure/.test(l)).slice(-2).join(" | ")}`, secret);

  step("Owner: key, descriptor, the DNS record it prints, the drop on 127.0.0.1");
  const drop = getDrop({ version, work, devDir });
  console.log(`  drop: ${drop.kind}: ${drop.image ?? drop.binary}${drop.digest ? ` (${drop.digest})` : ""}`);
  const owner = join(work, "owner");
  mkdirSync(owner, { mode: 0o700 });
  const key = initKey(cli, join(owner, "keys"));
  const dropPort = await freePort();
  const dropUrl = `https://127.0.0.1:${dropPort}/v1`;
  const descriptor = join(owner, "descriptor.cbor");
  cli.text([
    "descriptor", "--key", key, "--out", descriptor, "--carrier", `http=${dropUrl}`,
    "--limit-compact", "262144", "--limit-message", "1000000", "--accept", "tip/v1", "--profile", "tip",
  ]);
  const fingerprint = cli.text(["fingerprint", descriptor]).trim();
  const printed = sh(["descriptor", "--print-dns", descriptor]);
  check(printed.status === 0, `descriptor --print-dns printed: ${printed.out.trim()}`);
  check(
    /^LOCAL\._nightside\.DOMAIN\.\s+3600\s+IN\s+TXT\s+"/.test(printed.out.trim()),
    "the line is a TXT record for LOCAL._nightside.DOMAIN with a TTL of 3,600",
  );
  // The owner fills in LOCAL and DOMAIN, as the README says, and publishes
  // the line as printed.
  const record = parseTxtLine(printed.out.trim().replace(/^LOCAL\._nightside\.DOMAIN\./, `${RECORD_NAME}.`));
  const text = record.strings.join("");
  check(text === `v=ns1; k=${fingerprint}; d=${dropUrl}`, `the record is v=ns1, the owner's k and d=${dropUrl}`);
  const goodZone = { records: { [RECORD_NAME]: [record.strings] } };
  await doh.setZone(goodZone);

  const store = join(work, "drop-store");
  const dropHandle = startDrop({ drop, descriptor, store, port: dropPort, logs, args: ["--log"], logName: "drop.log" });
  cleanups.push(() => dropHandle.stop());
  await waitFor(dropHandle.output, /listening 127\.0\.0\.1:\d+\n/, 60_000, "the drop's start lines", dropHandle.alive);
  check(true, `the drop serves the descriptor at ${dropUrl}, on another origin than the stand-in, and nothing serves example.test`);
  const dropLog = () => dropHandle.output().split("\n").filter((l) => /^\d{4}-\d\d-\d\dT/.test(l));
  const count = (endpoint, status) => dropLog().filter((l) => l.split(" ")[1] === endpoint && (status === undefined || l.split(" ")[2] === String(status))).length;

  // ---------------------------------------------------------- send
  step(`Sender: nightside send --to ${ADDRESS} --doh <stand-in>`);
  const sender = join(work, "sender");
  mkdirSync(sender, { mode: 0o700 });
  const message = `tip, ${randomBytes(16).toString("hex")}\n`;
  const fileBytes = randomBytes(2048);
  writeFileSync(join(sender, "message.txt"), message);
  writeFileSync(join(sender, "evidence.bin"), fileBytes);
  await doh.clear();
  const before = { descriptor: count("descriptor"), messages: count("messages", 204) };
  const sent = sh(["send", "--to", ADDRESS, "--doh", doh.url, "--message", "message.txt", "--file", "evidence.bin", TEST], { cwd: sender });
  secret = phraseFrom(sent.err);
  check(sent.status === 0, `send exited 0 (${show(sent)})`);
  const id = sent.out.trim();
  check(/^[a-z2-7]{52}$/.test(id), `send printed the envelope id ${id}`);
  check(secret !== undefined, "send showed ten words on standard error (kept, never printed here)");
  check(!sent.out.includes(secret), "the words are not on standard output");
  const queries = await doh.log();
  check(queries.length === 1, `the stand-in was asked exactly once (${queries.length})`);
  const q = queries[0];
  check(
    q.method === "POST" && q.contentType === "application/dns-message" && q.qname === RECORD_NAME && q.qtype === "TXT",
    `the one query: POST application/dns-message, TXT ${RECORD_NAME}`,
  );
  check(q.id === 0 && q.dnssecOk === true, "message id 0 and the DNSSEC OK bit set (D5)");
  check(!queries.some((x) => x.qname === "example.test"), "no A, AAAA or any other query for example.test: the sender never looked for a website");
  check(count("descriptor", 200) === before.descriptor + 1, "the drop served the descriptor: it came from the drop's origin");
  check(count("messages", 204) === before.messages + 1, "the drop took the message");
  check(/checked against the k of the DNS record/.test(sent.err), "the CLI says the descriptor's fingerprint was checked against the record's k");
  const sentHits = searchFiles(sender, needlesOf(secret));
  check(sentHits.length === 0, `no file the sender's run left behind holds the phrase, two of its words or its token (${sentHits.join(", ") || "none"})`);

  const held = sh(["receipt", "--at", ADDRESS, "--doh", doh.url, TEST], { cwd: sender, input: `${secret}\n` });
  check(held.status === 0 && held.out.trim() === "status: held\nreply: none", `receipt: ${held.out.trim().replace(/\n/g, ", ")}`);

  // ---------------------------------------------------------- owner
  step("Owner: inbox, then reply");
  const inboxDir = join(owner, "inbox");
  const inbox = sh(["inbox", "--at", ADDRESS, "--doh", doh.url, "--key", key, "--out-dir", inboxDir, TEST]);
  check(inbox.status === 0, `inbox exited 0 (${show(inbox)})`);
  const msgDir = join(inboxDir, id);
  check(bytesEqual(readFileSync(join(msgDir, "part-1")), Buffer.from(message)), "the message reads back byte for byte");
  check(bytesEqual(readFileSync(join(msgDir, "part-2")), fileBytes), "the file reads back byte for byte");
  check(existsSync(join(msgDir, "reply-to")), "inbox wrote reply-to next to the parts");
  const answer = `answer, ${randomBytes(16).toString("hex")}\n`;
  const answerFile = randomBytes(1536);
  writeFileSync(join(owner, "answer.txt"), answer);
  writeFileSync(join(owner, "answer.bin"), answerFile);
  const replied = sh(["reply", "--at", ADDRESS, "--doh", doh.url, "--key", key, "--to-message", msgDir, "--message", join(owner, "answer.txt"), "--file", join(owner, "answer.bin"), TEST]);
  check(replied.status === 0 && /^[a-z2-7]{52}$/.test(replied.out.trim()), `reply exited 0 and printed the reply's id (${show(replied)})`);
  check(searchFiles(owner, needlesOf(secret)).length === 0, "nothing the owner's runs wrote holds the phrase or its token (reply-to included)");

  // ---------------------------------------------------------- the sender comes back
  step("Sender again, in a fresh folder with only the words and the address");
  const later = join(work, "sender-later");
  mkdirSync(later, { mode: 0o700 });
  const got = sh(["receipt", "--at", ADDRESS, "--doh", doh.url, "--out-dir", "reply", TEST], { cwd: later, input: `${secret}\n` });
  check(got.status === 0, `receipt exited 0 (${show(got)})`);
  check(got.out.startsWith("status: acknowledged\n"), "status: acknowledged");
  check(bytesEqual(readFileSync(join(later, "reply", "part-1")), Buffer.from(answer)), "the reply's text equals the owner's answer byte for byte");
  check(bytesEqual(readFileSync(join(later, "reply", "part-2")), answerFile), "the reply's file equals the owner's byte for byte");
  check(!/does not verify|not verified/i.test(got.err), "the reply's owner signature verified (an unverified reply is an error and writes nothing)");
  const laterHits = searchFiles(later, needlesOf(secret));
  check(laterHits.length === 0, `the second sender folder holds no trace of the phrase (${laterHits.join(", ") || "none"})`);

  const wrong = sh(["receipt", "--at", ADDRESS, "--doh", doh.url, TEST], { cwd: later, input: `${oneWordChanged(secret)}\n` });
  check(wrong.status === 0 && wrong.out.startsWith("status: nothing known"), `one word changed: ${wrong.out.trim().split("\n")[0]}`);
  writeFileSync(join(owner, "answer-2.txt"), "a second, different answer\n");
  const second = sh(["reply", "--at", ADDRESS, "--doh", doh.url, "--key", key, "--to-message", msgDir, "--message", join(owner, "answer-2.txt"), TEST]);
  check(second.status === 1 && /409|already/i.test(second.err), `a second, different reply is refused (${show(second)})`);

  step("The drop's store after the acknowledgement and the reply");
  const idBytes = fromBase32(id);
  const storeNeedles = [
    ...needlesOf(secret),
    { what: "the envelope id", bytes: idBytes },
    { what: "the envelope id in hex", bytes: Buffer.from(idBytes.toString("hex")) },
    { what: "the envelope id's text form", bytes: Buffer.from(id) },
  ];
  const storeHits = searchFiles(store, storeNeedles);
  check(storeHits.length === 0, `no stored file (name or content) holds the phrase, its token or the envelope id (${storeHits.join(", ") || "none"}; ${filesUnder(store).length} files)`);
  check(filesUnder(join(store, "m")).length === 0 && filesUnder(join(store, "i")).length === 0, "the message and its index are gone after the ack");
  check(filesUnder(join(store, "t")).length === 1 && filesUnder(join(store, "p")).length === 1, "the store keeps the receipt and the reply under the receipt id only");
  results.push(`Rust loop: send to ${ADDRESS}, receipt held, inbox, reply, receipt acknowledged with the reply: passed`);
  const logHits = searchFiles(logs, needlesOf(secret));
  check(logHits.length === 0, `the run's logs, which a failed CI run keeps, hold no trace of the phrase (${logHits.join(", ") || "none"})`);

  // ---------------------------------------------------------- trust and failure cases
  step("Trust and failure cases");
  writeFileSync(join(sender, "short.txt"), "a short tip\n");
  const other = cli.text(["fingerprint", initKey(cli, join(work, "other-owner"))]).trim();
  const attempt = async (label, zone, args, expect) => {
    if (zone !== undefined) {
      await doh.setZone(zone);
    }
    await doh.clear();
    const d0 = count("descriptor");
    const m0 = count("messages");
    const r = sh(["send", "--message", "short.txt", "--no-receipt", ...args, TEST], { cwd: sender });
    const asked = await doh.log();
    const outcome = { r, asked, descriptorFetched: count("descriptor") - d0, messages: count("messages") - m0 };
    expect(outcome);
    results.push(`${label}: ${outcome.r.status === 0 ? "sent" : "refused"} (${mask(r.err.trim().split("\n").filter((l) => !/warning/.test(l)).at(-1) ?? "", secret)})`);
  };
  const viaName = ["--to", ADDRESS, "--doh", doh.url];

  await attempt("record k is another owner's", { records: { [RECORD_NAME]: [[`v=ns1; k=${other}; d=${dropUrl}`]] } }, viaName, (o) => {
    check(o.r.status === 1, `a record whose k is not the drop's owner: refused (${show(o.r)})`);
    check(o.messages === 0, "the drop received no message");
    check(o.r.err.includes(other) && o.r.err.includes(fingerprint), "both fingerprints are shown");
  });
  await attempt("--fingerprint differs from the record", goodZone, [...viaName, "--fingerprint", other], (o) => {
    check(o.r.status === 1, `a pin that differs from the record: refused (${show(o.r)})`);
    check(o.descriptorFetched === 0 && o.messages === 0, "refused before the drop was contacted");
    check(o.r.err.includes(other) && o.r.err.includes(fingerprint), "both fingerprints are shown");
  });
  await attempt("no --doh", goodZone, ["--to", ADDRESS], (o) => {
    check(o.r.status !== 0 && /--doh/.test(o.r.err), `a name address without --doh: refused, naming --doh (${show(o.r)})`);
    check(o.asked.length === 0 && o.descriptorFetched === 0, "no request at all: the stand-in's log stays empty and the drop was not contacted");
  });
  await attempt("two v=ns1 records", { records: { [RECORD_NAME]: [record.strings, [`v=ns1; k=${other}; d=${dropUrl}`]] } }, viaName, (o) => {
    check(o.r.status === 1, `two v=ns1 records: refused (${show(o.r)})`);
    check(o.asked.length === 1 && o.descriptorFetched === 0 && o.messages === 0, "one query, and the drop was not contacted");
  });
  await attempt("no record (NXDOMAIN)", { records: {} }, viaName, (o) => {
    check(o.r.status === 1, `no record: refused (${show(o.r)})`);
    check(o.asked.length === 1 && o.asked[0].rcode === "NXDOMAIN" && o.descriptorFetched === 0, "NXDOMAIN, and the drop was not contacted");
  });
  await attempt("SERVFAIL", { records: goodZone.records, servfail: true }, viaName, (o) => {
    check(o.r.status === 1, `SERVFAIL (as for a bogus DNSSEC answer): refused (${show(o.r)})`);
    check(o.asked.length === 1 && o.asked[0].rcode === "SERVFAIL" && o.descriptorFetched === 0, "the answer was not used, and the drop was not contacted");
  });
  await doh.setZone(goodZone);

  // A key address has no port: the descriptor comes from the default port
  // of https://127.0.0.1. Under the CLI's test switch, which turns
  // https://{rest} into http://{rest} for a loopback host, that is port 80
  // (plain HTTP), not 443. A second drop with the same descriptor listens
  // on 127.0.0.1:80 when the system lets this user bind it (the workflow
  // allows it on the runner); the message then goes to the descriptor's
  // own address.
  const KEY_PORT = 80;
  const canBind = await new Promise((done) => {
    const s = createServer();
    s.once("error", (e) => done(e.code));
    s.listen(KEY_PORT, "127.0.0.1", () => s.close(() => done("ok")));
  });
  if (canBind === "ok") {
    const keyStore = join(work, "drop-80-store");
    const keyDrop = startDrop({ drop, descriptor, store: keyStore, port: KEY_PORT, logs, args: ["--log"], logName: "drop-80.log" });
    cleanups.push(() => keyDrop.stop());
    await waitFor(keyDrop.output, /listening 127\.0\.0\.1:80\n/, 60_000, "the port 80 drop's start lines", keyDrop.alive);
    await attempt("key address, no DNS", undefined, ["--to", `ns1:${fingerprint}@127.0.0.1`], (o) => {
      check(o.r.status === 0, `send to ns1:<fingerprint>@127.0.0.1: sent (${show(o.r)})`);
      check(o.asked.length === 0, "the stand-in was not asked anything");
      check(/descriptor 200/.test(keyDrop.output()), "the descriptor came from 127.0.0.1, the key address's host");
      check(o.messages === 1, "the message reached the drop at the descriptor's address");
    });
  } else if (rehearsal) {
    console.log(`  --  key address: cannot bind 127.0.0.1:${KEY_PORT} here (${canBind}); not rehearsed`);
    results.push(`key address, no DNS: NOT REHEARSED (127.0.0.1:${KEY_PORT} not bindable: ${canBind})`);
  } else {
    fail(`the key address case needs 127.0.0.1:${KEY_PORT} (${canBind}); the workflow allows it with net.ipv4.ip_unprivileged_port_start`);
  }
}

// ------------------------------------------------------------ the JavaScript path

function packDevLibraries(devJs, work) {
  const base = join(work, "dev-packages");
  const tarballs = join(base, "tarballs");
  mkdirSync(tarballs, { recursive: true });
  const dirs = { "@starside-io/nightside": "js", "@starside-io/nightside-carrier-http": "carrier-http", "@starside-io/nightside-drop": "drop", "@starside-io/nightside-form": "form" };
  const packed = {};
  for (const name of LIBRARIES) {
    const from = join(devJs, dirs[name]);
    const to = join(base, dirs[name]);
    mkdirSync(to);
    const pkg = JSON.parse(readFileSync(join(from, "package.json"), "utf8"));
    for (const entry of [...(pkg.files ?? ["dist"]), "README.md"]) {
      if (existsSync(join(from, entry))) {
        run("cp", ["-R", join(from, entry), join(to, entry)]);
      }
    }
    for (const [dep, spec] of Object.entries(pkg.dependencies ?? {})) {
      if (spec.startsWith("workspace:")) {
        pkg.dependencies[dep] = `file:${packed[dep]}`;
      }
    }
    delete pkg.scripts;
    delete pkg.devDependencies;
    writeFileSync(join(to, "package.json"), JSON.stringify(pkg, null, 2));
    const out = npm(["pack", "--ignore-scripts", "--pack-destination", tarballs, "--json"], to);
    packed[name] = join(tarballs, JSON.parse(out)[0].filename);
  }
  return packed;
}

async function jsPath({ version, devJs, cli, work, logs, tlsDir }) {
  step("JavaScript path: the four libraries in a clean project");
  const project = join(work, "js-project");
  if (devJs !== undefined) {
    const packed = packDevLibraries(devJs, work);
    installProject(project, LIBRARIES.map((n) => packed[n]));
  } else {
    installProject(project, LIBRARIES.map((n) => `${n}@${version}`));
    for (const name of LIBRARIES) {
      check(installedVersion(project, name) === version, `${name} is ${version}`);
    }
  }
  checkOnlyScope(project, "@starside-io");
  const jsWork = join(work, "js");
  mkdirSync(jsWork, { mode: 0o700 });
  const scenario = fileURLToPath(new URL("./js-scenario.mjs", import.meta.url));
  const [command, prefix] = cli.spec;
  const r = run(
    process.execPath,
    [scenario, "--project", project, "--work", jsWork, "--logs", logs, "--tls", tlsDir, "--cli", JSON.stringify([command, ...prefix])],
    { stdio: ["ignore", "inherit", "inherit"], env: { ...process.env, NODE_EXTRA_CA_CERTS: join(tlsDir, "ca.pem") } },
  );
  check(r.status === 0, "the JavaScript scenario passed");
  results.push("JavaScript loop and both cross checks: passed");
}

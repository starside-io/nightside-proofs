// SPDX-License-Identifier: Apache-2.0 OR MIT
// The onion proof:
//
//   node proofs/onion/run.mjs [--version X] [--tor PATH]
//
// A sender whose client runs no script reaches a drop only through a real
// Tor onion service, hands it messages sealed on the sender's own machine,
// and the owner reads them back through Tor. The drop never sees plaintext.
//
// 1. Tools: the CLI from npm in its own clean folder; the drop as the
//    published image ghcr.io/starside-io/nightside-drop:X (else
//    `cargo install nightside-drop`, reported); `tor` on PATH (the
//    workflow installs the distribution's package).
// 2. Owner, in its own folder: `nightside init`, a first Tor that hosts a
//    v3 onion service forwarding port 80 to the drop on 127.0.0.1, its
//    hostname, a descriptor with only `onion=http://HOST/v1`, then the drop
//    with that descriptor and `--no-script`, on 127.0.0.1 only.
// 3. A second Tor, the sender's and the owner's client, with a SOCKS port
//    on 127.0.0.1. Wait (bounded) until the onion answers through it.
// 4. Sender, in its own folder, three paths, each its own random message:
//    a. paste: the no-script page through Tor with curl, its markup and
//       header fields; the descriptor through Tor, its fingerprint against
//       the owner's; `nightside seal --armor` offline; the block posted as
//       the form posts it (multipart, field armor) through Tor.
//    b. file: the same with a binary .nightside file to {addr}/file.
//    c. CLI: `nightside send` to the onion address without --tor-proxy
//       fails and the store gains nothing; with --tor-proxy it is sent.
// 5. The store holds none of the three plaintexts. The owner reads all
//    three with `nightside inbox --tor-proxy`, each equal byte for byte,
//    and the store is empty after the acknowledgement.
//
// Rehearsal switches, never set by a workflow:
//   NIGHTSIDE_PROOFS_DEV_BIN_DIR=DIR   use DIR/nightside and DIR/nightside-drop
//                                      instead of the published packages
//   --without-tor                      no Tor: every step that needs none,
//                                      against the drop on loopback
// A run with either is a rehearsal and proves nothing about published
// packages or about Tor.

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { parseArgs } from "node:util";
import { cliFor, DEV_BIN_DIR_VARIABLE, devBinDir, initKey, makeCli } from "../shared/cli.mjs";
import { bytesEqual, check, fail, run, runMain, step, versionUnderTest, workDir } from "../shared/util.mjs";
import { checkPasteForm, checkScriptFreePage, curl } from "./nojs.mjs";
import { checkLoopbackOnly, freePort, getDrop, startDrop, waitFor } from "../shared/services.mjs";
import { onionHostname, startTor, syntheticOnionHost } from "./services.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    tor: { type: "string", default: "tor" },
    "without-tor": { type: "boolean", default: false },
  },
});

const ADDRESS_PATH = "/v1";
const TOR_BOOTSTRAP_MS = 5 * 60_000;
const ONION_REACHABLE_MS = 5 * 60_000;

/** Every file under `dir`, recursively. */
function filesUnder(dir) {
  if (!existsSync(dir)) {
    return [];
  }
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...filesUnder(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

const messagesIn = (store) => filesUnder(join(store, "m")).length;

function atLeast02(version) {
  const [major, minor] = version.split(".").map(Number);
  return major > 0 || minor >= 2;
}

const cleanups = [];
const timings = [];
let rehearsal = false;

runMain("onion", async () => {
  const t0 = Date.now();
  const mark = (what) => timings.push([what, Date.now() - t0]);
  try {
    await main(mark);
  } finally {
    for (const cleanup of cleanups.reverse()) {
      try {
        await cleanup();
      } catch (e) {
        console.error(`  cleanup failed: ${e?.message ?? e}`);
      }
    }
    if (timings.length > 0) {
      console.log("\n== Timings (seconds since start)");
      for (const [what, ms] of timings) {
        console.log(`  ${(ms / 1000).toFixed(1).padStart(7)}  ${what}`);
      }
    }
    if (rehearsal) {
      console.log(
        "\nREHEARSAL: this run used a developer switch. It proves nothing about the published packages" +
          (values["without-tor"] ? " and nothing about Tor" : "") +
          ".",
      );
    }
  }
});

async function main(mark) {
  const version = versionUnderTest(values.version);
  const devDir = devBinDir();
  const withTor = !values["without-tor"];
  rehearsal = devDir !== undefined || !withTor;
  if (devDir === undefined && !atLeast02(version)) {
    fail(`the onion proof needs Nightside 0.2 or later; ${version} has no --no-script, --armor or --tor-proxy`);
  }
  const work = workDir("onion");
  const logs = join(work, "logs");
  mkdirSync(logs, { mode: 0o700 });
  console.log(
    `node ${process.version} on ${process.platform}-${process.arch}\nversion under test: ${version}\nworking folder: ${work}`,
  );
  if (devDir !== undefined) {
    console.log(`\nREHEARSAL: ${DEV_BIN_DIR_VARIABLE}=${devDir}; the published packages are not used`);
  }
  if (!withTor) {
    console.log("\nREHEARSAL: --without-tor; every step that needs Tor is skipped and the drop is reached on loopback");
  }

  // ------------------------------------------------------------ tools
  step("Tools");
  const cli = devDir !== undefined ? makeCli(join(devDir, "nightside")) : cliFor(undefined, work, version);
  const cliVersion = cli.text(["--version"]).trim();
  console.log(`  nightside: ${cli.describe} (${cliVersion})`);
  if (devDir === undefined) {
    check(cliVersion === `nightside ${version}`, `the CLI is ${version}`);
  }
  const drop = getDrop({ version, work, devDir });
  console.log(`  drop: ${drop.kind}: ${drop.image ?? drop.binary}${drop.digest ? ` (${drop.digest})` : ""}`);
  if (drop.binary !== undefined) {
    const dropVersion = run(drop.binary, ["--version"], { stdio: ["ignore", "pipe", "pipe"] }).stdout.toString().trim();
    console.log(`  nightside-drop --version: ${dropVersion}`);
    if (devDir === undefined) {
      check(dropVersion === `nightside-drop ${version}`, `the drop is ${version}`);
    }
  }
  if (withTor) {
    const torVersion = run(values.tor, ["--version"], { stdio: ["ignore", "pipe", "pipe"] });
    check(torVersion.status === 0, `tor runs: ${torVersion.stdout.toString().split("\n")[0].trim()}`);
  }
  mark("tools ready");

  // ------------------------------------------------------------ owner
  step("Owner, in its own folder: key, onion service, descriptor, drop");
  const owner = join(work, "owner");
  mkdirSync(owner, { mode: 0o700 });
  const key = initKey(cli, join(owner, "keys"));
  const dropPort = await freePort();
  let serviceTor;
  let host;
  if (withTor) {
    serviceTor = startTor({
      tor: values.tor,
      dir: join(work, "tor-service"),
      logs,
      name: "service",
      lines: [
        "SocksPort 0",
        `HiddenServiceDir ${join(work, "tor-service", "hs")}`,
        `HiddenServicePort 80 127.0.0.1:${dropPort}`,
      ],
    });
    cleanups.push(() => serviceTor.stop());
    host = await onionHostname(join(work, "tor-service", "hs"), 60_000, () => !serviceTor.state.exited);
    check(true, `the onion service's address, from the hostname file Tor wrote: ${host}`);
  } else {
    host = syntheticOnionHost();
    console.log(`  --  no Tor: a well-formed v3 onion name that nothing serves stands in: ${host}`);
  }
  const onionAddress = `http://${host}${ADDRESS_PATH}`;
  const loopbackAddress = `https://127.0.0.1:${dropPort}${ADDRESS_PATH}`;
  const descriptor = join(owner, "descriptor.cbor");
  const carriers = ["--carrier", `onion=${onionAddress}`];
  if (!withTor) {
    // The rehearsal has no Tor, so the CLI needs an http address to reach
    // the drop at all (with --insecure-plain-http-loopback).
    carriers.push("--carrier", `http=${loopbackAddress}`);
  }
  cli.text([
    "descriptor",
    "--key",
    key,
    "--out",
    descriptor,
    ...carriers,
    "--limit-compact",
    "262144",
    "--limit-message",
    "1000000",
    "--accept",
    "contact/v1",
    "--profile",
    "contact",
  ]);
  const fingerprint = cli.text(["fingerprint", descriptor]).trim();
  check(/^[a-z2-7]{52}$/.test(fingerprint), `the owner's fingerprint: ${fingerprint}`);
  const inspected = cli.text(["inspect", descriptor]);
  check(inspected.includes(onionAddress), `the descriptor lists onion=${onionAddress}`);
  if (withTor) {
    check(!inspected.includes("https://"), "the descriptor lists no http (clearnet) address");
  } else {
    console.log(`  --  no Tor: the descriptor also lists http=${loopbackAddress}, so the CLI can reach the drop`);
  }

  const store = join(work, "drop-store");
  const dropHandle = startDrop({ drop, descriptor, store, port: dropPort, logs });
  cleanups.push(async () => {
    const stopped = await dropHandle.stop();
    console.log(`  drop stopped (exit ${stopped.code ?? stopped.signal})`);
  });
  const started = await waitFor(
    dropHandle.output,
    /fingerprint ([a-z2-7]{52})\nlistening (\S+)\n/,
    60_000,
    "the drop's start lines",
    dropHandle.alive,
  );
  console.log(`  drop: ${dropHandle.describe}`);
  check(started[1] === fingerprint, "the drop printed the owner's fingerprint");
  check(started[2] === `127.0.0.1:${dropPort}`, `the drop says it listens on ${started[2]}, loopback only`);
  await checkLoopbackOnly(dropPort);
  mark("drop listening");

  // ------------------------------------------------------------ client Tor
  let socksPort;
  if (withTor) {
    step("The client Tor, and the onion service through it");
    socksPort = await freePort();
    const clientTor = startTor({
      tor: values.tor,
      dir: join(work, "tor-client"),
      logs,
      name: "client",
      lines: [`SocksPort 127.0.0.1:${socksPort}`],
    });
    cleanups.push(() => clientTor.stop());
    await Promise.all([serviceTor.bootstrapped(TOR_BOOTSTRAP_MS), clientTor.bootstrapped(TOR_BOOTSTRAP_MS)]);
    mark("both Tor instances bootstrapped");
    check(true, `both Tor instances bootstrapped; client SOCKS on 127.0.0.1:${socksPort}`);
    const until = Date.now() + ONION_REACHABLE_MS;
    let attempts = 0;
    let lastError = "";
    for (;;) {
      attempts += 1;
      try {
        const r = curl({
          url: `http://${host}/.well-known/nightside`,
          socksPort,
          dir: join(work, "sender", "probe"),
          timeoutSec: 120,
        });
        if (r.status === 200) {
          break;
        }
        lastError = `HTTP ${r.status}`;
      } catch (e) {
        lastError = e.message;
      }
      if (Date.now() > until) {
        fail(
          `the onion service did not answer through Tor within ${ONION_REACHABLE_MS / 60_000} minutes ` +
            `(${attempts} attempts; last: ${lastError}). Tor logs: ${logs}`,
        );
      }
      await new Promise((done) => setTimeout(done, 5_000));
    }
    mark(`onion service reachable through Tor (attempt ${attempts})`);
    check(true, `GET http://${host}/.well-known/nightside answered 200 through Tor (attempt ${attempts})`);
  }

  // Where the sender's no-script client goes: the onion address through
  // Tor, or (rehearsal) the drop's loopback port directly.
  const base = withTor ? `http://${host}` : `http://127.0.0.1:${dropPort}`;
  const via = withTor ? "through Tor" : "on loopback (rehearsal)";
  const sender = join(work, "sender");
  mkdirSync(sender, { recursive: true, mode: 0o700 });
  const responses = join(sender, "responses");
  const plaintexts = {};
  const newMessage = (label) => {
    const text = `onion proof, ${label} path, ${randomBytes(24).toString("hex")}\n`;
    plaintexts[label] = Buffer.from(text, "utf8");
    const file = join(sender, `${label}.txt`);
    writeFileSync(file, text);
    return file;
  };

  // ------------------------------------------------------------ a. paste
  step(`a. Paste: the no-script page, ${via}`);
  const page = curl({ url: `${base}${ADDRESS_PATH}/paste`, socksPort, dir: responses });
  check(page.status === 200, `GET ${ADDRESS_PATH}/paste is 200 (${page.ms} ms)`);
  const html = checkScriptFreePage(page, "page");
  checkPasteForm(html, { p: ADDRESS_PATH, fingerprint });
  const again = curl({ url: `${base}${ADDRESS_PATH}/paste`, socksPort, dir: responses });
  check(bytesEqual(again.body, page.body), "a second GET gets the same bytes (nothing per visitor)");

  const fetched = curl({ url: `${base}/.well-known/nightside`, socksPort, dir: responses });
  check(fetched.status === 200, `the descriptor download is 200 ${via}`);
  const downloaded = join(sender, "nightside-descriptor.cbor");
  writeFileSync(downloaded, fetched.body);
  check(
    cli.text(["fingerprint", downloaded]).trim() === fingerprint,
    "the downloaded descriptor's fingerprint equals the one the owner printed",
  );
  check(bytesEqual(fetched.body, readFileSync(descriptor)), "the downloaded descriptor is the owner's file byte for byte");

  const pasteArmor = join(sender, "paste-message.txt");
  cli.text([
    "seal",
    "--to",
    downloaded,
    "--fingerprint",
    fingerprint,
    "--message",
    newMessage("paste"),
    "--armor",
    "--out",
    pasteArmor,
  ]);
  const armorText = readFileSync(pasteArmor, "utf8");
  check(
    armorText.startsWith("-----BEGIN NIGHTSIDE MESSAGE-----\n") && armorText.endsWith("-----END NIGHTSIDE MESSAGE-----\n"),
    "seal --armor wrote one armor block, offline",
  );
  // A browser sends a textarea's line breaks as CR LF.
  const pasted = join(sender, "paste-as-browser-sends.txt");
  writeFileSync(pasted, armorText.replace(/\n/g, "\r\n"));
  const beforePaste = messagesIn(store);
  const pasteResult = curl({
    url: `${base}${ADDRESS_PATH}/paste`,
    socksPort,
    method: "POST",
    form: { name: "armor", file: pasted, kind: "text" },
    dir: responses,
  });
  check(pasteResult.status === 200, `POST ${ADDRESS_PATH}/paste (field armor, CR LF lines) is 200 ${via}`);
  const successHtml = checkScriptFreePage(pasteResult, "paste result");
  check(!successHtml.includes("<form"), "the success page has no form");
  check(messagesIn(store) === beforePaste + 1, "the store gained one message");
  mark("paste path done");

  // ------------------------------------------------------------ b. file
  step(`b. File: a binary .nightside file, ${via}`);
  const fileEnvelope = join(sender, "message.nightside");
  cli.text(["seal", "--to", downloaded, "--fingerprint", fingerprint, "--message", newMessage("file"), "--out", fileEnvelope]);
  const first = readFileSync(fileEnvelope)[0];
  check(first >= 0x80 && first <= 0x9b, "seal wrote a binary envelope (a CBOR array head first)");
  const beforeFile = messagesIn(store);
  const fileResult = curl({
    url: `${base}${ADDRESS_PATH}/file`,
    socksPort,
    method: "POST",
    form: { name: "file", file: fileEnvelope, kind: "file" },
    dir: responses,
  });
  check(fileResult.status === 200, `POST ${ADDRESS_PATH}/file (field file) is 200 ${via}`);
  checkScriptFreePage(fileResult, "file result");
  check(bytesEqual(fileResult.body, pasteResult.body), "the success page is byte for byte the paste's");
  check(messagesIn(store) === beforeFile + 1, "the store gained one message");
  mark("file path done");

  // ------------------------------------------------------------ c. CLI
  step("c. CLI: nightside send to the onion address");
  const cliMessage = newMessage("cli");
  const beforeRefused = messagesIn(store);
  const refused = cli.call(["send", "--to", onionAddress, "--fingerprint", fingerprint, "--message", cliMessage], {
    allowFailure: true,
  });
  const refusedErr = refused.stderr.toString();
  check(refused.status === 1, `without --tor-proxy, send to ${onionAddress} exits 1 (exit ${refused.status})`);
  check(refusedErr.includes("--tor-proxy"), `the error names --tor-proxy (${refusedErr.trim()})`);
  check(refused.stdout.length === 0, "it prints no envelope id");
  check(messagesIn(store) === beforeRefused, "the store gained nothing");

  const beforeSend = messagesIn(store);
  let sent;
  if (withTor) {
    sent = cli.call([
      "send",
      "--to",
      onionAddress,
      "--fingerprint",
      fingerprint,
      "--message",
      cliMessage,
      "--tor-proxy",
      `socks5h://127.0.0.1:${socksPort}`,
    ]);
  } else {
    console.log("  --  no Tor: send goes to the loopback http address with --insecure-plain-http-loopback instead");
    sent = cli.call([
      "send",
      "--to",
      loopbackAddress,
      "--fingerprint",
      fingerprint,
      "--message",
      cliMessage,
      "--insecure-plain-http-loopback",
    ]);
  }
  const envelopeId = sent.stdout.toString().trim();
  check(/^[a-z2-7]{52}$/.test(envelopeId), `send printed an envelope id: ${envelopeId}`);
  console.log(`  send said on standard error: ${sent.stderr.toString().trim().replace(/\n/g, " | ")}`);
  check(messagesIn(store) === beforeSend + 1, "the store gained one message");
  mark("CLI path done");

  // ------------------------------------------------------------ the store
  step("The drop's store");
  const stored = filesUnder(store);
  check(messagesIn(store) === 3, `the store holds three messages (${messagesIn(store)})`);
  for (const [label, bytes] of Object.entries(plaintexts)) {
    const token = bytes.toString("utf8").trim().split(" ").at(-1);
    const holding = stored.filter((f) => {
      const content = readFileSync(f);
      return content.includes(bytes) || content.includes(Buffer.from(token));
    });
    check(holding.length === 0, `no file in the store holds the ${label} plaintext or its random part (${stored.length} files)`);
  }
  for (const f of stored) {
    check((statSync(f).mode & 0o077) === 0, `store file ${f.slice(store.length)} is private to the drop's user`);
  }

  // ------------------------------------------------------------ owner reads
  step(`The owner reads all three, ${withTor ? "through Tor" : "on loopback (rehearsal)"}`);
  const inboxDir = join(owner, "inbox");
  const inboxArgs = withTor
    ? ["inbox", "--at", onionAddress, "--key", key, "--out-dir", inboxDir, "--tor-proxy", `socks5h://127.0.0.1:${socksPort}`]
    : ["inbox", "--at", loopbackAddress, "--key", key, "--out-dir", inboxDir, "--insecure-plain-http-loopback"];
  const inbox = cli.call(inboxArgs);
  console.log(`  inbox said on standard error: ${inbox.stderr.toString().trim().replace(/\n/g, " | ")}`);
  const ids = existsSync(inboxDir) ? readdirSync(inboxDir) : [];
  check(ids.length === 3, `inbox wrote three messages (${ids.join(", ")})`);
  check(ids.includes(envelopeId), "one of them is the id send printed");
  const read = ids.map((id) => readFileSync(join(inboxDir, id, "part-1")));
  for (const [label, bytes] of Object.entries(plaintexts)) {
    check(read.filter((b) => bytesEqual(b, bytes)).length === 1, `the ${label} message reads back byte for byte`);
  }
  check(messagesIn(store) === 0, "after the acknowledgement the store holds no message");
  mark("owner read all three");

  const listArgs = withTor
    ? ["inbox", "--at", onionAddress, "--key", key, "--list", "--tor-proxy", `socks5h://127.0.0.1:${socksPort}`]
    : ["inbox", "--at", loopbackAddress, "--key", key, "--list", "--insecure-plain-http-loopback"];
  check(cli.text(listArgs).trim() === "", "inbox --list is empty");

  if (!withTor) {
    console.log(
      "\nNot rehearsed without Tor: the onion service, the client Tor, curl through SOCKS, " +
        "send and inbox with --tor-proxy.",
    );
  }
}

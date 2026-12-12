// SPDX-License-Identifier: Apache-2.0 OR MIT
// The flaky proof:
//
//   node proofs/flaky/run.mjs [--version X] [--seed N] [--size-mib 1024]
//        [--js-size-mib 64] [--cross-size-mib 16] [--paths rust,js]
//
// A sender delivers a 1 GiB file to a drop through a connection that keeps
// failing, the owner fetches it through an equally bad one, and the file
// arrives byte for byte, with bounded memory on both sides and no plaintext
// on the drop. The faults come from proofs/shared/fault-proxy.mjs, seeded:
// the seed is printed, and --seed (or FLAKY_SEED) replays the same plan.
//
// Rust path:
//  1. The CLI from npm, the drop as the published image (else cargo
//     install, reported), /usr/bin/time for peak memory.
//  2. The owner: `nightside init`, a descriptor whose only address is the
//     fault proxy on 127.0.0.1 and whose limits.message takes the file;
//     the drop on 127.0.0.1 with a quota for it.
//  3. A 1 GiB file generated from the seed, its SHA-256 and sample windows
//     recorded, never held in memory.
//  4. `nightside send` through the proxy, killed outright twice at random
//     points of the upload, and `nightside send --resume` until it is
//     done (bounded): the same envelope id every time, the sealed file
//     never written again, one message on the drop, the state directory
//     empty at the end.
//  5. The drop's store holds none of the sample windows.
//  6. `nightside inbox` through a second proxy with the same faults until
//     done (bounded): SHA-256 and size equal to the source.
//  7. Peak resident memory of every sender and receiver run under 256 MiB.
//
// JavaScript path: proofs/flaky/js-scenario.mjs, in a child node.
//
// Rehearsal switches, never set by a workflow:
//   NIGHTSIDE_PROOFS_DEV_BIN_DIR=DIR   DIR/nightside and DIR/nightside-drop
//   NIGHTSIDE_PROOFS_DEV_JS_DIR=DIR    the four packages from DIR (a
//                                      Nightside checkout's packages/, built),
//                                      copied and packed in this run's folder
// A run with either is a rehearsal and proves nothing about published
// packages.

import { randomInt } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { cliFor, DEV_BIN_DIR_VARIABLE, devBinDir, initKey, makeCli } from "../shared/cli.mjs";
import { mulberry32, startFaultProxy } from "../shared/fault-proxy.mjs";
import { checkLoopbackOnly, freePort, getDrop, sleep, startDrop, waitFor } from "../shared/services.mjs";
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
import { filesUnder, hashFile, messageLimit, MiB, requireFree, searchTree, writeSource } from "./data.mjs";
import { startMeasured, timeAvailable } from "./measure.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    seed: { type: "string" },
    "size-mib": { type: "string", default: "1024" },
    "js-size-mib": { type: "string", default: "64" },
    "cross-size-mib": { type: "string", default: "16" },
    paths: { type: "string", default: "rust,js" },
  },
});

export const DEV_JS_DIR_VARIABLE = "NIGHTSIDE_PROOFS_DEV_JS_DIR";
const LIBRARIES = [
  "@starside-io/nightside",
  "@starside-io/nightside-carrier-http",
  "@starside-io/nightside-drop",
  "@starside-io/nightside-form",
];
const COMPACT = 262_144;
const MEMORY_BOUND = 256 * MiB;
// Bounds on rerunning: a refused window makes runs fail at once, so the
// bound is on time as well as on attempts.
const MAX_SEND_ATTEMPTS = 100;
const MAX_INBOX_ATTEMPTS = 100;
const PHASE_BUDGET_MS = 20 * 60_000;
const BETWEEN_ATTEMPTS_MS = 3000;
const ATTEMPT_WATCHDOG_MS = 20 * 60_000;
const KILLS = 2;

function atLeast03(version) {
  const [major, minor] = version.split(".").map(Number);
  return major > 0 || minor >= 3;
}

const summary = [];
const cleanups = [];
let rehearsal = false;

runMain("flaky", async () => {
  const t0 = Date.now();
  try {
    await main();
  } finally {
    for (const cleanup of cleanups.reverse()) {
      try {
        await cleanup();
      } catch (e) {
        console.error(`  cleanup failed: ${e?.message ?? e}`);
      }
    }
    console.log(`\n== Summary (wall time ${((Date.now() - t0) / 1000).toFixed(1)} s)`);
    for (const line of summary) {
      console.log(`  ${line}`);
    }
    if (rehearsal) {
      console.log("\nREHEARSAL: this run used a developer switch. It proves nothing about the published packages.");
    }
  }
});

async function main() {
  const version = versionUnderTest(values.version);
  const devDir = devBinDir();
  const devJs = process.env[DEV_JS_DIR_VARIABLE] || undefined;
  rehearsal = devDir !== undefined || devJs !== undefined;
  if (devDir === undefined && !atLeast03(version)) {
    fail(`the flaky proof needs Nightside 0.3 or later; ${version} has no uploads`);
  }
  // An empty --seed or FLAKY_SEED (a workflow_dispatch with no seed input
  // passes an empty string) means no seed was given: draw one.
  const seedText = values.seed || process.env.FLAKY_SEED || String(randomInt(0, 2 ** 32));
  if (!/^\d{1,10}$/.test(seedText) || Number(seedText) >= 2 ** 32) {
    fail(`the seed is a number from 0 to 4294967295, not ${seedText}`);
  }
  const seed = Number(seedText);
  const paths = new Set(values.paths.split(","));
  const size = Number(values["size-mib"]) * MiB;
  const work = workDir("flaky");
  const logs = join(work, "logs");
  mkdirSync(logs, { mode: 0o700 });
  console.log(
    `node ${process.version} on ${process.platform}-${process.arch}\nversion under test: ${version}\n` +
      `seed: ${seed} (replay with --seed ${seed})\nworking folder: ${work}`,
  );
  summary.push(`seed ${seed}`);
  if (devDir !== undefined) {
    console.log(`\nREHEARSAL: ${DEV_BIN_DIR_VARIABLE}=${devDir}; the published CLI and drop are not used`);
  }
  if (devJs !== undefined) {
    console.log(`\nREHEARSAL: ${DEV_JS_DIR_VARIABLE}=${devJs}; the published libraries are not used`);
  }

  step("Tools");
  check(timeAvailable(), "/usr/bin/time is there to measure peak memory");
  let cli = devDir !== undefined ? makeCli(join(devDir, "nightside")) : cliFor(undefined, work, version);
  if (devDir === undefined) {
    // The npm package's launcher is a node process that runs the native
    // binary as its child. Memory is measured, and kills are aimed, at the
    // binary itself, found through the package's own findBinary.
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
  const [cliCommand, cliPrefix] = cli.spec;

  if (paths.has("rust")) {
    await rustPath({ version, devDir, cli, seed, size, work, logs });
  }
  if (paths.has("js")) {
    await jsPath({ version, devJs, cli: [cliCommand, ...cliPrefix], seed, work, logs });
  }
}

// ------------------------------------------------------------ the Rust path

async function rustPath({ version, devDir, cli, seed, size, work, logs }) {
  const sizeText = `${size / MiB} MiB`;
  step(`Rust path: disk for a ${sizeText} transfer`);
  // At the peak: the sealed copy in the state directory and the drop's
  // store while the upload runs (the source is deleted once sealed), then
  // the store, the received file and the inbox's cache of sealed chunks
  // of the part in progress. Three copies, plus room for the rest.
  const need = 3 * size + 512 * MiB;
  const free = requireFree(work, need, `the ${sizeText} Rust path`);
  check(true, `${(free / 2 ** 30).toFixed(1)} GiB free, ${(need / 2 ** 30).toFixed(2)} GiB needed`);

  const drop = getDrop({ version, work, devDir });
  console.log(`  drop: ${drop.kind}: ${drop.image ?? drop.binary}${drop.digest ? ` (${drop.digest})` : ""}`);
  summary.push(`drop: ${drop.kind}`);
  if (drop.binary !== undefined && devDir === undefined) {
    const v = run(drop.binary, ["--version"], { stdio: ["ignore", "pipe", "pipe"] }).stdout.toString().trim();
    check(v === `nightside-drop ${version}`, `the drop is ${version}`);
  }

  step("Rust path: owner key, descriptor, drop on loopback");
  const owner = join(work, "owner");
  mkdirSync(owner, { mode: 0o700 });
  const key = initKey(cli, join(owner, "keys"));
  const dropPort = await freePort();
  const proxyPort = await freePort();
  const address = `https://127.0.0.1:${proxyPort}/v1`;
  const descriptor = join(owner, "descriptor.cbor");
  const limit = messageLimit(size);
  cli.text([
    "descriptor", "--key", key, "--out", descriptor,
    "--carrier", `http=${address}`,
    "--limit-compact", String(COMPACT), "--limit-message", String(limit),
    "--accept", "contact/v1", "--profile", "contact",
  ]);
  const fingerprint = cli.text(["fingerprint", descriptor]).trim();
  check(true, `descriptor for ${address} (the fault proxy), limits.message ${limit}, fingerprint ${fingerprint}`);
  const store = join(work, "drop-store");
  const quota = 3 * size + 256 * MiB;
  const dropHandle = startDrop({
    drop, descriptor, store, port: dropPort, logs, args: ["--quota", String(quota)], logName: "drop-rust.log",
  });
  cleanups.push(async () => {
    await dropHandle.stop();
    rmSync(store, { recursive: true, force: true });
  });
  const started = await waitFor(dropHandle.output, /fingerprint ([a-z2-7]{52})\nlistening (\S+)\n/, 60_000, "the drop's start lines", dropHandle.alive);
  check(started[1] === fingerprint && started[2] === `127.0.0.1:${dropPort}`, `the drop listens on ${started[2]} with the owner's fingerprint`);
  await checkLoopbackOnly(dropPort);

  const sendProxy = await startFaultProxy({ port: proxyPort, target: dropPort, seed, label: "rust-send", logs });
  cleanups.push(() => sendProxy.stop());
  console.log(`  fault proxy rust-send on 127.0.0.1:${proxyPort}; first outage windows (ms): ${JSON.stringify(sendProxy.windows.slice(0, 3))}`);

  step(`Rust path: a ${sizeText} source from seed ${seed}`);
  const sender = join(work, "sender");
  mkdirSync(sender, { mode: 0o700 });
  const source = join(sender, "large.bin");
  const tGen = Date.now();
  const src = writeSource(source, size, seed);
  check(statSync(source).size === size, `wrote ${size} bytes in ${((Date.now() - tGen) / 1000).toFixed(1)} s, SHA-256 ${src.sha256}`);
  const messageText = `flaky proof message, seed ${seed}\n`;
  const messageFile = join(sender, "message.txt");
  writeFileSync(messageFile, messageText);
  cleanups.push(() => rmSync(source, { force: true }));

  step("Rust path: send through the fault proxy, killed twice, resumed until done");
  const stateDir = join(sender, "state");
  const result = await sendWithResumes({ cli, address, fingerprint, messageFile, source, stateDir, seed, logDir: logs });
  const { id } = result;
  check(result.kills === KILLS, `the sender was killed outright ${result.kills} times and resumed`);
  check(existsSync(stateDir) && readdirSync(stateDir).length === 0, "the sender's state directory is empty");
  const messages = filesUnder(join(store, "m"));
  check(messages.length === 1, `the drop holds exactly one message (${messages.length})`);
  const sendStats = await sendProxy.stop();
  report("rust-send", sendStats);
  summary.push(
    `Rust send: ${result.attempts.length} attempts (${result.kills} killed, ${result.gaveUp} gave up), ` +
      `${(result.ms / 1000).toFixed(1)} s, peak RSS ${mib(result.peak)}`,
  );

  step("Rust path: the drop's store holds no plaintext");
  const needles = [...src.windows.map((w) => w.bytes), Buffer.from(messageText)];
  const scan = searchTree(store, needles);
  check(
    scan.hits.length === 0,
    `none of ${src.windows.length} sample windows of 64 bytes, nor the message text, is in the store (${scan.files} files, ${scan.bytes} bytes searched)`,
  );

  step("Rust path: inbox through a second fault proxy, until done");
  const readProxy = await startFaultProxy({ port: proxyPort, target: dropPort, seed, label: "rust-read", logs });
  cleanups.push(() => readProxy.stop());
  const inDir = join(owner, "inbox");
  cleanups.push(() => rmSync(inDir, { recursive: true, force: true }));
  const read = await inboxUntilDone({ cli, address, key, inDir, id, logDir: logs });
  const part2 = join(inDir, id, "part-2");
  const got = hashFile(part2);
  check(got.size === size, `the received file is ${got.size} bytes, as the source`);
  check(got.sha256 === src.sha256, `the received file's SHA-256 equals the source's (${got.sha256})`);
  rmSync(part2);
  check(bytesEqual(readFileSync(join(inDir, id, "part-1")), Buffer.from(messageText)), "the message text equals byte for byte");
  check(!existsSync(join(inDir, `${id}.partial`)), "no .partial folder is left");
  check(filesUnder(join(store, "m")).length === 0, "after the acknowledgement the drop holds no message");
  const listed = await retrySync(() => cli.call(["inbox", "--at", address, "--key", key, "--list", "--insecure-plain-http-loopback"], { allowFailure: true }), 20);
  check(listed.stdout.toString().trim() === "", "inbox --list through the proxy is empty");
  const readStats = await readProxy.stop();
  report("rust-read", readStats);
  summary.push(`Rust inbox: ${read.attempts.length} attempts, ${(read.ms / 1000).toFixed(1)} s, peak RSS ${mib(read.peak)}`);

  step("Rust path: peak memory");
  check(result.peak > 0 && result.peak < MEMORY_BOUND, `sender peak resident memory ${mib(result.peak)} < ${mib(MEMORY_BOUND)}`);
  check(read.peak > 0 && read.peak < MEMORY_BOUND, `receiver peak resident memory ${mib(read.peak)} < ${mib(MEMORY_BOUND)}`);
  const faults = sendStats.faultsInjected + readStats.faultsInjected;
  summary.push(
    `faults injected: ${sendStats.faultsInjected} on send, ${readStats.faultsInjected} on read (${faults} in all); ` +
      `chunk PUTs sent again ${sendStats.chunkPutsSentAgain}, chunk GETs sent again ${readStats.chunkGetsSentAgain}`,
  );
}

const mib = (bytes) => `${(bytes / MiB).toFixed(1)} MiB`;

function report(label, stats) {
  console.log(
    `  ${label}: ${stats.connections} connections, ${stats.faultsInjected} faults injected ` +
      `(reset ${stats.faults.reset}, truncate ${stats.faults.truncate}, stall ${stats.faults.stall}, ` +
      `refused windows ${stats.faults.outage} totalling ${(stats.outageMs / 1000).toFixed(1)} s, ${stats.refusedConnections} connections refused in them), ` +
      `${stats.requestsSentAgain} requests sent again (chunk PUTs ${stats.chunkPutsSentAgain}, chunk GETs ${stats.chunkGetsSentAgain}); ` +
      `clean connections took ${stats.cleanConnectionMs.p50} ms at the median, ${stats.cleanConnectionMs.p90} ms at the 90th percentile`,
  );
}

/** Runs `call` until it exits 0, at most `max` times, 2 s apart. */
async function retrySync(call, max) {
  let last;
  for (let i = 0; i < max; i++) {
    last = call();
    if (last.status === 0) {
      return last;
    }
    await sleep(2000);
  }
  fail(`gave up after ${max} attempts: ${last.stderr.toString().trim()}`);
}

function pendingIds(cli, stateDir) {
  const r = cli.call(["send", "--pending", "--state-dir", stateDir]);
  return r.stdout.toString().split("\n").filter(Boolean).map((line) => line.split(/\s+/)[0]);
}

async function sendWithResumes({ cli, address, fingerprint, messageFile, source, stateDir, seed, logDir }) {
  const [command, prefix] = cli.spec;
  const rng = mulberry32((seed ^ 0x6b696c6c) >>> 0);
  const attempts = [];
  let id;
  let sealedStat;
  let kills = 0;
  let gaveUp = 0;
  let lastPercent = 0;
  const started = Date.now();
  for (let n = 1; n <= MAX_SEND_ATTEMPTS && Date.now() - started < PHASE_BUDGET_MS; n++) {
    let args;
    if (id === undefined) {
      const pending = existsSync(stateDir) ? pendingIds(cli, stateDir) : [];
      if (pending.length > 0) {
        fail(`a pending upload exists (${pending.join(", ")}) but no run said it sealed one`);
      }
      args = ["send", "--to", address, "--fingerprint", fingerprint, "--message", messageFile, "--file", source, "--state-dir", stateDir, "--insecure-plain-http-loopback"];
    } else {
      const pending = pendingIds(cli, stateDir);
      if (pending.length === 0) {
        console.log("  --  nothing pending: the last run was killed after the drop committed");
        break;
      }
      check(pending.length === 1 && pending[0] === id, `attempt ${n}: send --pending lists exactly ${id}`);
      const now = statSync(join(stateDir, `${id}.nightside`));
      check(
        now.ino === sealedStat.ino && now.mtimeMs === sealedStat.mtimeMs && now.size === sealedStat.size,
        `attempt ${n}: the sealed file is the one first written (inode ${now.ino}, ${now.size} bytes, never rewritten)`,
      );
      args = ["send", "--resume", id, "--state-dir", stateDir, "--insecure-plain-http-loopback"];
    }
    const killAt =
      kills < KILLS ? Math.min(90, (kills === 0 ? 15 : lastPercent + 10) + Math.floor(rng() * 25)) : Infinity;
    let seenId;
    let sealing = false;
    let percent = -1;
    let killing;
    const handle = startMeasured(command, [...prefix, ...args], {
      onLine: (line) => {
        const sealed = /sealed message ([a-z2-7]{52}) /.exec(line);
        if (sealed) {
          seenId = sealed[1];
        }
        if (/sealing \d+ of \d+ bytes/.test(line)) {
          sealing = true;
        }
        const up = /uploading (\d+) of (\d+) bytes \((\d+)%\)/.exec(line);
        if (up) {
          percent = Number(up[3]);
          if (killing === undefined && percent >= killAt && percent < 100) {
            killing = handle.kill();
          }
        }
      },
    });
    const watchdog = setTimeout(() => handle.kill().catch(() => {}), ATTEMPT_WATCHDOG_MS);
    const r = await handle.done;
    clearTimeout(watchdog);
    if (killing !== undefined) {
      await killing;
    }
    const kind = n === 1 || id === undefined ? "send" : "resume";
    writeFileSync(join(logDir, `send-attempt-${n}.stderr.log`), r.stderr);
    const outcome = r.killed ? `killed at ${percent}%` : r.status === 0 ? "done" : `exit ${r.status}`;
    const tail = r.stderr.split("\n").filter((l) => /^nightside: /.test(l) && !/ing \d+ of \d+ bytes/.test(l)).slice(-1)[0] ?? "";
    console.log(`  attempt ${n} (${kind}): ${outcome} after ${(r.ms / 1000).toFixed(1)} s, peak RSS ${mib(r.peakRssBytes ?? 0)}${r.killed || r.status === 0 ? "" : `: ${tail}`}`);
    attempts.push({ n, kind, outcome, ms: r.ms, peak: r.peakRssBytes ?? 0 });
    if (percent >= 0) {
      lastPercent = percent;
    }
    if (kind === "resume") {
      check(!sealing, `attempt ${n}: the resume sealed nothing (no sealing progress)`);
    }
    if (seenId !== undefined) {
      if (id === undefined) {
        id = seenId;
        sealedStat = statSync(join(stateDir, `${id}.nightside`));
        check(true, `sealed once, envelope id ${id}`);
        rmSync(source);
        check(true, "the source is deleted now that it is sealed (disk)");
      } else {
        check(seenId === id, `attempt ${n} names the same envelope id`);
      }
    }
    if (r.killed) {
      kills += 1;
    } else if (r.status === 0) {
      const printed = r.stdout.trim();
      check(printed === id, `attempt ${n} printed the envelope id ${printed}, the same as sealed`);
      return finish();
    } else {
      gaveUp += 1;
      if (id !== undefined && /resume/.test(r.stderr)) {
        check(r.stderr.includes(id), `attempt ${n}: the CLI gave up and named the same id to resume`);
      }
      await sleep(BETWEEN_ATTEMPTS_MS);
    }
  }
  if (id === undefined) {
    fail(`nothing was sealed in ${attempts.length} attempts`);
  }
  if (attempts.at(-1)?.outcome !== "done" && pendingIds(cli, stateDir).length > 0) {
    fail(`the upload did not finish in ${attempts.length} attempts and ${PHASE_BUDGET_MS / 60_000} minutes`);
  }
  return finish();

  function finish() {
    return {
      id,
      kills,
      gaveUp,
      attempts,
      ms: Date.now() - started,
      peak: Math.max(...attempts.map((a) => a.peak)),
    };
  }
}

async function inboxUntilDone({ cli, address, key, inDir, id, logDir }) {
  const [command, prefix] = cli.spec;
  const attempts = [];
  const started = Date.now();
  for (let n = 1; n <= MAX_INBOX_ATTEMPTS && Date.now() - started < PHASE_BUDGET_MS; n++) {
    const handle = startMeasured(command, [...prefix, "inbox", "--at", address, "--key", key, "--out-dir", inDir, "--insecure-plain-http-loopback"]);
    const watchdog = setTimeout(() => handle.kill().catch(() => {}), ATTEMPT_WATCHDOG_MS);
    const r = await handle.done;
    clearTimeout(watchdog);
    const tail = r.stderr.split("\n").filter((l) => /^nightside: /.test(l) && !/ing \d+ of \d+ bytes/.test(l)).slice(-1)[0] ?? "";
    writeFileSync(join(logDir, `inbox-attempt-${n}.stderr.log`), r.stderr);
    const done = r.status === 0 && existsSync(join(inDir, id, "part-2"));
    console.log(`  inbox attempt ${n}: ${done ? "done" : `exit ${r.status}`} after ${(r.ms / 1000).toFixed(1)} s, peak RSS ${mib(r.peakRssBytes ?? 0)}${done ? "" : `: ${tail}`}`);
    attempts.push({ n, ms: r.ms, peak: r.peakRssBytes ?? 0, done });
    if (done) {
      return { attempts, ms: Date.now() - started, peak: Math.max(...attempts.map((a) => a.peak)) };
    }
    await sleep(BETWEEN_ATTEMPTS_MS);
  }
  fail(`inbox did not finish in ${attempts.length} attempts and ${PHASE_BUDGET_MS / 60_000} minutes`);
}

// ------------------------------------------------------------ the JavaScript path

/**
 * The four libraries from a Nightside checkout's built packages/ (a
 * rehearsal): each package's package.json, dist and licences are copied
 * into this run's folder, `workspace:*` dependencies are pointed at the
 * sibling tarball, and each is packed with npm there. Nothing is written
 * into the checkout.
 */
function packDevLibraries(devJs, work) {
  const base = join(work, "dev-packages");
  const tarballs = join(base, "tarballs");
  mkdirSync(tarballs, { recursive: true });
  const dirs = { "@starside-io/nightside": "js", "@starside-io/nightside-carrier-http": "carrier-http", "@starside-io/nightside-drop": "drop", "@starside-io/nightside-form": "form" };
  const packed = {};
  for (const name of LIBRARIES) {
    const from = join(devJs, dirs[name]);
    if (!existsSync(join(from, "dist"))) {
      fail(`${DEV_JS_DIR_VARIABLE}: ${from} has no dist folder (not built)`);
    }
    const to = join(base, dirs[name]);
    mkdirSync(to);
    const pkg = JSON.parse(readFileSync(join(from, "package.json"), "utf8"));
    for (const entry of [...(pkg.files ?? ["dist"]), "README.md"]) {
      if (existsSync(join(from, entry))) {
        cpSync(join(from, entry), join(to, entry), { recursive: true });
      }
    }
    for (const [dep, spec] of Object.entries(pkg.dependencies ?? {})) {
      if (spec.startsWith("workspace:")) {
        if (packed[dep] === undefined) {
          fail(`${name} depends on ${dep}, which is not packed yet`);
        }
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

async function jsPath({ version, devJs, cli, seed, work, logs }) {
  const jsSize = Number(values["js-size-mib"]) * MiB;
  const crossSize = Number(values["cross-size-mib"]) * MiB;
  step("JavaScript path: the four libraries in a clean project");
  requireFree(work, 4 * jsSize + 512 * MiB, "the JavaScript path");
  const project = join(work, "js-project");
  if (devJs !== undefined) {
    const packed = packDevLibraries(devJs, work);
    installProject(project, LIBRARIES.map((n) => packed[n]));
    console.log("  --  rehearsal: packed from the checkout's built dist folders, not from the registry");
  } else {
    installProject(project, LIBRARIES.map((n) => `${n}@${version}`));
    for (const name of LIBRARIES) {
      check(installedVersion(project, name) === version, `${name} is ${version}`);
    }
  }
  checkOnlyScope(project, "@starside-io");

  const tls = makeLoopbackCertificates();
  const tlsDir = join(work, "tls");
  mkdirSync(tlsDir, { mode: 0o700 });
  writeFileSync(join(tlsDir, "ca.pem"), tls.caPem);
  writeFileSync(join(tlsDir, "cert.pem"), tls.certPem);
  writeFileSync(join(tlsDir, "key.pem"), tls.keyPem, { mode: 0o600 });

  step("JavaScript path: scenario, in a child node that trusts the run's CA");
  const scenario = fileURLToPath(new URL("./js-scenario.mjs", import.meta.url));
  const jsWork = join(work, "js");
  mkdirSync(jsWork, { mode: 0o700 });
  const result = run(
    process.execPath,
    [
      scenario, "--project", project, "--work", jsWork, "--logs", logs, "--tls", tlsDir,
      "--cli", JSON.stringify(cli), "--seed", String(seed), "--size", String(jsSize), "--cross-size", String(crossSize),
    ],
    { stdio: ["ignore", "inherit", "inherit"], env: { ...process.env, NODE_EXTRA_CA_CERTS: join(tlsDir, "ca.pem") } },
  );
  check(result.status === 0, "the JavaScript scenario passed");
  const jsSummary = join(jsWork, "summary.json");
  if (existsSync(jsSummary)) {
    for (const line of JSON.parse(readFileSync(jsSummary, "utf8"))) {
      summary.push(line);
    }
  }
  rmSync(jsWork, { recursive: true, force: true });
}

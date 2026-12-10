// SPDX-License-Identifier: Apache-2.0 OR MIT
// Long-running parts shared by the proofs: free loopback ports, background
// processes with their output in a log file, and the drop (container image,
// cargo build or a developer binary). Each is stopped through the handle
// that started it, never by port or by name.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, connect } from "node:net";
import { networkInterfaces } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { check, fail, run, runOk } from "./util.mjs";
export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** A port that was free on 127.0.0.1 a moment ago. */
export function freePort() {
  return new Promise((done, failed) => {
    const server = createServer();
    server.once("error", failed);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });
}

/**
 * Starts a background process whose output goes to `logPath` only (never a
 * pipe into this process, which blocks while synchronous commands run).
 */
export function startBackground(command, args, logPath, env = process.env) {
  const fd = openSync(logPath, "a", 0o600);
  const child = spawn(command, args, { stdio: ["ignore", fd, fd], env, windowsHide: true });
  closeSync(fd);
  const state = { exited: false, code: null, signal: null };
  child.on("exit", (code, signal) => Object.assign(state, { exited: true, code, signal }));
  child.on("error", (e) => Object.assign(state, { exited: true, error: e }));
  return {
    child,
    state,
    logPath,
    log: () => (existsSync(logPath) ? readFileSync(logPath, "utf8") : ""),
    async stop() {
      if (state.exited) {
        return state;
      }
      const exited = new Promise((done) => child.once("exit", () => done()));
      child.kill("SIGTERM");
      const timer = setTimeout(() => child.kill("SIGKILL"), 15_000);
      await exited;
      clearTimeout(timer);
      return state;
    },
  };
}

/** Polls `read()` until `pattern` matches it, or fails after `timeoutMs`. */
export async function waitFor(read, pattern, timeoutMs, what, alive = () => true) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const text = read();
    const match = pattern.exec(text);
    if (match) {
      return match;
    }
    if (!alive()) {
      fail(`${what}: the process exited first; its output:\n${text}`);
    }
    if (Date.now() > until) {
      fail(`${what}: not seen within ${Math.round(timeoutMs / 1000)} s; output so far:\n${text}`);
    }
    await sleep(250);
  }
}

// ---------------------------------------------------------------- the drop

export const DROP_IMAGE = "ghcr.io/starside-io/nightside-drop";

/**
 * Gets the drop at `version`: the published container image if it can be
 * pulled (and this is Linux, where the container can share the host's
 * loopback), else `cargo install nightside-drop` into `work/cargo-root`.
 * With a developer folder, that folder's binary (a rehearsal).
 */
export function getDrop({ version, work, devDir }) {
  if (devDir !== undefined) {
    return { kind: "developer binary (rehearsal)", binary: join(devDir, "nightside-drop") };
  }
  const image = `${DROP_IMAGE}:${version}`;
  if (process.platform === "linux") {
    console.log(`  $ docker pull ${image}`);
    const pulled = run("docker", ["pull", image], { stdio: ["ignore", "pipe", "pipe"] });
    if (pulled.status === 0) {
      const digest = runOk("docker", ["image", "inspect", "--format", "{{index .RepoDigests 0}}", image]).trim();
      return { kind: "container image", image, digest };
    }
    console.log(
      `  docker pull ${image} failed (exit ${pulled.status}): ${pulled.stderr.toString().trim()}\n` +
        "  falling back to cargo install nightside-drop",
    );
  } else {
    console.log(`  not Linux (${process.platform}): the image cannot share this host's loopback; using cargo`);
  }
  const root = join(work, "cargo-root");
  console.log(`  $ cargo install nightside-drop --version ${version} --locked --root ${root}`);
  runOk("cargo", ["install", "nightside-drop", "--version", version, "--locked", "--root", root], {
    stdio: ["ignore", "inherit", "inherit"],
  });
  return { kind: "cargo install (image not used)", binary: join(root, "bin", "nightside-drop") };
}

/**
 * Starts the drop with `args` (by default `--no-script`), listening on
 * 127.0.0.1:`port` only. `logName` names its log file in `logs`. The
 * container runs with the host's network (so 127.0.0.1 is the host's
 * loopback and nothing is published), as the current user (so the store
 * folder, 0700, is its own).
 */
export function startDrop({ drop, descriptor, store, port, logs, args = ["--no-script"], logName = "drop.log" }) {
  mkdirSync(store, { recursive: true, mode: 0o700 });
  const listen = `127.0.0.1:${port}`;
  const logPath = join(logs, logName);
  if (drop.image !== undefined) {
    const name = `nightside-proof-drop-${randomBytes(6).toString("hex")}`;
    const id = runOk("docker", [
      "run",
      "--detach",
      "--name",
      name,
      "--network",
      "host",
      "--user",
      `${process.getuid()}:${process.getgid()}`,
      "--volume",
      `${store}:/var/lib/nightside`,
      "--volume",
      `${descriptor}:/etc/nightside/descriptor.cbor:ro`,
      drop.image,
      "--descriptor",
      "/etc/nightside/descriptor.cbor",
      "--store",
      "/var/lib/nightside",
      "--listen",
      listen,
      ...args,
    ]).trim();
    let stopped;
    const logsNow = () => {
      const r = run("docker", ["logs", id], { stdio: ["ignore", "pipe", "pipe"] });
      return r.stdout.toString() + r.stderr.toString();
    };
    const running = () =>
      run("docker", ["inspect", "--format", "{{.State.Running}}", id], { stdio: ["ignore", "pipe", "pipe"] })
        .stdout.toString()
        .trim() === "true";
    return {
      listen,
      describe: `container ${id.slice(0, 12)} (${drop.image})`,
      output: logsNow,
      alive: running,
      async stop() {
        if (stopped !== undefined) {
          return stopped;
        }
        run("docker", ["stop", "--time", "10", id], { stdio: ["ignore", "pipe", "pipe"] });
        const exitCode = run("docker", ["inspect", "--format", "{{.State.ExitCode}}", id], {
          stdio: ["ignore", "pipe", "pipe"],
        })
          .stdout.toString()
          .trim();
        writeFileSync(logPath, logsNow());
        run("docker", ["rm", id], { stdio: ["ignore", "pipe", "pipe"] });
        stopped = { code: Number(exitCode) };
        return stopped;
      },
    };
  }
  const handle = startBackground(
    drop.binary,
    ["--descriptor", descriptor, "--store", store, "--listen", listen, ...args],
    logPath,
  );
  return {
    listen,
    describe: `process ${handle.child.pid} (${drop.binary})`,
    output: handle.log,
    alive: () => !handle.state.exited,
    stop: handle.stop,
  };
}

/** Every non-loopback IPv4 and IPv6 address of this machine. */
export function nonLoopbackAddresses() {
  const out = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) {
      if (!a.internal && !a.address.startsWith("fe80:")) {
        out.push(a.address);
      }
    }
  }
  return out;
}

/** Resolves "refused", "connected" or "timeout" for a TCP connect. */
export function tryConnect(host, port, timeoutMs = 3000) {
  return new Promise((done) => {
    const socket = connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      done("timeout");
    }, timeoutMs);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.destroy();
      done("connected");
    });
    socket.once("error", (e) => {
      clearTimeout(timer);
      done(e.code === "ECONNREFUSED" ? "refused" : `error ${e.code}`);
    });
  });
}

/** Checks that `port` takes connections on 127.0.0.1 and on no other address. */
export async function checkLoopbackOnly(port) {
  check((await tryConnect("127.0.0.1", port)) === "connected", `the drop takes connections on 127.0.0.1:${port}`);
  const others = nonLoopbackAddresses();
  if (others.length === 0) {
    console.log("  --  this machine has no non-loopback address to try");
  }
  for (const address of others) {
    const result = await tryConnect(address, port);
    check(result !== "connected", `the drop does not answer on ${address} port ${port} (${result})`);
  }
}

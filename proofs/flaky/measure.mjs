// SPDX-License-Identifier: Apache-2.0 OR MIT
// Runs a command without blocking (so it can be killed at a chosen point)
// under /usr/bin/time, which reports the peak resident memory of the
// command: `-v` on Linux (GNU time, "Maximum resident set size (kbytes)"),
// `-l` on macOS (BSD time, "maximum resident set size", in bytes).

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import process from "node:process";
import { fail, run } from "../shared/util.mjs";

const TIME = "/usr/bin/time";

export function timeAvailable() {
  return existsSync(TIME) && (process.platform === "linux" || process.platform === "darwin");
}

function peakRss(stderr) {
  if (process.platform === "linux") {
    const m = /Maximum resident set size \(kbytes\): (\d+)/.exec(stderr);
    return m ? Number(m[1]) * 1024 : undefined;
  }
  const m = /(\d+)\s+maximum resident set size/.exec(stderr);
  return m ? Number(m[1]) : undefined;
}

/**
 * Starts `command args` under /usr/bin/time. `onLine(line)` sees each line
 * of standard error as it arrives. Returns { done, kill }: `done` resolves
 * { status, signal, killed, stdout, stderr, peakRssBytes, ms }; `kill()`
 * sends SIGKILL to the command itself (the child of the time process this
 * handle started, found by its parent pid), so time still reports on it.
 */
export function startMeasured(command, args, { env = process.env, onLine = () => {} } = {}) {
  if (!timeAvailable()) {
    fail(`${TIME} is needed to measure peak memory on ${process.platform}`);
  }
  const started = Date.now();
  const child = spawn(TIME, [process.platform === "linux" ? "-v" : "-l", command, ...args], {
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const out = [];
  let err = "";
  let partial = "";
  let killed = false;
  let finished = false;
  child.stdout.on("data", (d) => out.push(d));
  child.stderr.on("data", (d) => {
    const text = d.toString();
    err += text;
    partial += text;
    const lines = partial.split("\n");
    partial = lines.pop();
    for (const line of lines) {
      onLine(line);
    }
  });
  const done = new Promise((resolve) => {
    child.on("close", (status, signal) => {
      finished = true;
      resolve({
        status,
        signal,
        killed,
        stdout: Buffer.concat(out).toString(),
        stderr: err,
        peakRssBytes: peakRss(err),
        ms: Date.now() - started,
      });
    });
  });
  return {
    done,
    async kill() {
      for (let i = 0; i < 50; i++) {
        const r = run("pgrep", ["-P", String(child.pid)], { stdio: ["ignore", "pipe", "pipe"] });
        const pids = r.stdout.toString().trim().split(/\s+/).filter(Boolean).map(Number);
        if (pids.length > 0) {
          killed = true;
          for (const pid of pids) {
            try {
              process.kill(pid, "SIGKILL");
            } catch (e) {
              if (e.code !== "ESRCH") {
                throw e;
              }
              // It had exited already.
            }
          }
          return pids;
        }
        if (finished) {
          return [];
        }
        await new Promise((d) => setTimeout(d, 20));
      }
      fail(`no child of the time process ${child.pid} to kill`);
    },
  };
}

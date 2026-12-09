// SPDX-License-Identifier: Apache-2.0 OR MIT
// Helpers shared by every proof. Built-in Node modules only.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { devNull } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const repoRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)));

/** The version under test: NIGHTSIDE_VERSION, else 0.1.0. */
export const DEFAULT_VERSION = "0.1.0";
export function versionUnderTest(given) {
  const version = given ?? process.env.NIGHTSIDE_VERSION ?? DEFAULT_VERSION;
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
    fail(`not a version: ${version}`);
  }
  return version;
}

export class ProofFailure extends Error {}

export function fail(message) {
  throw new ProofFailure(message);
}

export function check(condition, message) {
  if (!condition) {
    fail(message);
  }
  console.log(`  ok  ${message}`);
}

export function step(title) {
  console.log(`\n== ${title}`);
}

/** Runs `main` and exits 1 with a clear line on a failed check. */
export function runMain(name, main) {
  main().then(
    () => {
      console.log(`\n${name}: passed`);
    },
    (e) => {
      if (e instanceof ProofFailure) {
        console.error(`\n${name}: FAILED: ${e.message}`);
      } else {
        console.error(`\n${name}: FAILED with an unexpected error:\n${e?.stack ?? e}`);
      }
      process.exitCode = 1;
    },
  );
}

/**
 * A fresh working folder for one run: PROOF_TMP if set (CI uses the runner's
 * temp folder), else this repository's git-ignored tmp/.
 */
export function workDir(name) {
  const base = process.env.PROOF_TMP ? resolve(process.env.PROOF_TMP) : join(repoRoot, "tmp");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = join(base, `${name}-${stamp}-${process.pid}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function bytesEqual(a, b) {
  return Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
}

/** Quotes one argument for cmd.exe. The proofs never pass `"` or `%`. */
function cmdQuote(arg) {
  if (/["%]/.test(arg)) {
    fail(`argument not safe for cmd.exe: ${arg}`);
  }
  return /^[\w@+=:,./\\-]+$/.test(arg) ? arg : `"${arg}"`;
}

/**
 * Runs a command to completion. On Windows a `.cmd` shim (what npm installs)
 * can only run through cmd.exe, so those go through the shell with quoting.
 */
export function run(command, args, options = {}) {
  const viaShell = process.platform === "win32" && !/\.exe$/i.test(command);
  const result = viaShell
    ? spawnSync([command, ...args].map(cmdQuote).join(" "), {
        ...options,
        shell: true,
        windowsHide: true,
      })
    : spawnSync(command, args, { ...options, windowsHide: true });
  if (result.error !== undefined) {
    fail(`cannot run ${command}: ${result.error.message}`);
  }
  return {
    status: result.status,
    signal: result.signal,
    stdout: result.stdout ?? Buffer.alloc(0),
    stderr: result.stderr ?? Buffer.alloc(0),
  };
}

/** Runs a command and fails unless it exits 0. Returns stdout as text. */
export function runOk(command, args, options = {}) {
  const result = run(command, args, options);
  if (result.status !== 0) {
    fail(
      `${command} ${args.join(" ")} exited with ${result.status ?? result.signal}\n` +
        `stdout: ${result.stdout.toString()}\nstderr: ${result.stderr.toString()}`,
    );
  }
  return result.stdout.toString();
}

/**
 * The environment every npm command runs with: no user config is read (so
 * no ~/.npmrc and no token), the public registry, no audit, no funding notes.
 */
export function npmEnv(extra = {}) {
  return {
    ...process.env,
    NPM_CONFIG_USERCONFIG: devNull,
    NPM_CONFIG_AUDIT: "false",
    NPM_CONFIG_FUND: "false",
    NPM_CONFIG_UPDATE_NOTIFIER: "false",
    NPM_CONFIG_REGISTRY: "https://registry.npmjs.org/",
    ...extra,
  };
}

/** npm-cli.js of the npm that ships with this node, so no shell is needed. */
function npmCli() {
  const bin = dirname(process.execPath);
  const candidates = [
    join(bin, "node_modules", "npm", "bin", "npm-cli.js"),
    join(bin, "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
  ];
  return candidates.find((path) => existsSync(path));
}

export function npm(args, cwd, extraEnv = {}) {
  const cli = npmCli();
  const env = npmEnv(extraEnv);
  console.log(`  $ npm ${args.join(" ")}`);
  if (cli !== undefined) {
    return runOk(process.execPath, [cli, ...args], { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
  }
  return runOk(process.platform === "win32" ? "npm.cmd" : "npm", args, {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

/** Every package name installed under `dir/node_modules`, nested ones included. */
export function installedPackages(dir) {
  const names = new Set();
  const walk = (modules) => {
    if (!existsSync(modules)) {
      return;
    }
    for (const entry of readdirSync(modules, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) {
        continue;
      }
      const full = join(modules, entry.name);
      if (entry.name.startsWith("@")) {
        for (const inner of readdirSync(full, { withFileTypes: true })) {
          visit(join(full, inner.name), `${entry.name}/${inner.name}`);
        }
      } else {
        visit(full, entry.name);
      }
    }
  };
  const visit = (path, name) => {
    names.add(name);
    walk(join(path, "node_modules"));
  };
  walk(join(dir, "node_modules"));
  return names;
}

/** Package names in the lock file of a project, whether installed or not. */
export function lockedPackages(dir) {
  const lock = JSON.parse(readFileSync(join(dir, "package-lock.json"), "utf8"));
  const names = new Set();
  for (const key of Object.keys(lock.packages ?? {})) {
    if (key === "") {
      continue;
    }
    const at = key.lastIndexOf("node_modules/");
    names.add(key.slice(at + "node_modules/".length));
  }
  return names;
}

/** Fails unless every installed and locked package is in `scope`. */
export function checkOnlyScope(dir, scope) {
  const installed = installedPackages(dir);
  const locked = lockedPackages(dir);
  const outside = [...new Set([...installed, ...locked])].filter((n) => !n.startsWith(`${scope}/`));
  check(installed.size > 0, `packages were installed in ${dir}`);
  check(
    outside.length === 0,
    `nothing outside ${scope} installed or locked (found: ${[...installed].sort().join(", ")})` +
      (outside.length ? `; outside: ${outside.join(", ")}` : ""),
  );
  return installed;
}

/** Creates a clean npm project in `dir` and installs `specs` with --ignore-scripts. */
export function installProject(dir, specs) {
  mkdirSync(dir, { recursive: true });
  npm(["init", "-y"], dir);
  npm(["install", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", ...specs], dir);
}

/** The installed version of `name` in a project. */
export function installedVersion(dir, name) {
  return JSON.parse(readFileSync(join(dir, "node_modules", ...name.split("/"), "package.json"), "utf8"))
    .version;
}

/**
 * The `nightside` command of an npm install in `dir` (the launcher from
 * @starside-io/nightside-cli, run with this node), as [command, prefixArgs].
 */
export function npmCliCommand(dir) {
  return [process.execPath, [join(dir, "node_modules", "@starside-io", "nightside-cli", "dist", "bin.js")]];
}

/**
 * Imports `specifier` as installed in `project` (not from this repository),
 * through the package's own `exports`.
 */
export async function importFrom(project, specifier) {
  const { createRequire } = await import("node:module");
  const { pathToFileURL } = await import("node:url");
  const path = createRequire(join(project, "package.json")).resolve(specifier);
  return import(pathToFileURL(path).href);
}

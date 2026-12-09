// SPDX-License-Identifier: Apache-2.0 OR MIT
// The nightside CLI as the proofs call it, and the owner setup every proof
// shares: a key file in a given folder (never the home folder) and a signed
// descriptor.

import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import process from "node:process";
import {
  check,
  checkOnlyScope,
  fail,
  installedVersion,
  installProject,
  npmCliCommand,
  run,
  step,
} from "./util.mjs";

/**
 * A CLI handle. `command` is an executable path or a name on PATH; `prefix`
 * is put before every argument list (for `node bin.js`).
 */
export function makeCli(command, prefix = []) {
  const call = (args, options = {}) => {
    const result = run(command, [...prefix, ...args], {
      stdio: [options.input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      input: options.input,
      env: { ...process.env, ...options.env },
    });
    if (options.allowFailure !== true && result.status !== 0) {
      fail(
        `nightside ${args.join(" ")} exited with ${result.status ?? result.signal}\n` +
          `stderr: ${result.stderr.toString()}`,
      );
    }
    return result;
  };
  return {
    describe: [command, ...prefix].join(" "),
    spec: [command, prefix],
    call,
    text: (args, options) => call(args, options).stdout.toString(),
  };
}

/**
 * The CLI for the library and browser proofs: `--cli PATH` if given, else
 * @starside-io/nightside-cli installed from npm into its own clean folder,
 * where only @starside-io packages may land.
 */
export function cliFor(given, work, version) {
  if (given !== undefined) {
    return makeCli(given);
  }
  step(`Install @starside-io/nightside-cli@${version} from npm into its own folder`);
  const dir = join(work, "cli");
  installProject(dir, [`@starside-io/nightside-cli@${version}`]);
  checkOnlyScope(dir, "@starside-io");
  check(
    installedVersion(dir, "@starside-io/nightside-cli") === version,
    `@starside-io/nightside-cli is ${version}`,
  );
  const [command, prefix] = npmCliCommand(dir);
  return makeCli(command, prefix);
}

/**
 * DEVELOPER SWITCH, NOT FOR CI. NIGHTSIDE_PROOFS_DEV_BIN_DIR names a folder
 * holding `nightside` and `nightside-drop` binaries (for example a local
 * build), which a proof that honours it uses instead of installing the
 * published packages. A run with it set is a rehearsal: it says nothing
 * about any published package. No workflow sets it. Returns the absolute
 * folder, or undefined when it is not set.
 */
export const DEV_BIN_DIR_VARIABLE = "NIGHTSIDE_PROOFS_DEV_BIN_DIR";
export function devBinDir() {
  const value = process.env[DEV_BIN_DIR_VARIABLE];
  if (value === undefined || value === "") {
    return undefined;
  }
  const dir = resolve(value);
  for (const name of ["nightside", "nightside-drop"]) {
    if (!existsSync(join(dir, name))) {
      fail(`${DEV_BIN_DIR_VARIABLE} is set to ${dir}, which has no ${name}`);
    }
  }
  return dir;
}

/** `nightside init` into `dir`; returns the key file path. */
export function initKey(cli, dir) {
  const key = join(dir, "key.cbor");
  const out = cli.text(["init", "--dir", dir]);
  if (!existsSync(key)) {
    fail(`nightside init --dir ${dir} did not write ${key}; it printed:\n${out}`);
  }
  return key;
}

/** Signs a descriptor for one http carrier address. Returns { path, fingerprint }. */
export function makeDescriptor(cli, { key, out, address, form, accept = "contact/v1", profile = "contact" }) {
  const args = [
    "descriptor",
    "--key",
    key,
    "--out",
    out,
    "--carrier",
    `http=${address}`,
    "--limit-compact",
    "262144",
    "--limit-message",
    "1000000",
    "--accept",
    accept,
    "--profile",
    profile,
  ];
  if (form !== undefined) {
    args.push("--form", form);
  }
  cli.text(args);
  const fingerprint = cli.text(["fingerprint", out]).trim();
  if (!/^[a-z2-7]{52}$/.test(fingerprint)) {
    fail(`nightside fingerprint printed something unexpected: ${fingerprint}`);
  }
  return { path: out, fingerprint };
}

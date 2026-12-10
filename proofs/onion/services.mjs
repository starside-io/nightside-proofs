// SPDX-License-Identifier: Apache-2.0 OR MIT
// The onion proof's two Tor instances and the stand-in onion name of the
// rehearsal. Ports, background processes and the drop are in
// ../shared/services.mjs. Each Tor is stopped through its handle.

import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fail } from "../shared/util.mjs";
import { startBackground, waitFor } from "../shared/services.mjs";

// ---------------------------------------------------------------- Tor

function torrcValue(path) {
  if (/[\s"\\]/.test(path)) {
    fail(`path not usable in a torrc without quoting: ${path}`);
  }
  return path;
}

/**
 * Starts one Tor as the current user, with its own data directory under
 * `dir`, no system torrc (an empty defaults file) and a log file in `logs`.
 * `lines` are the instance's own torrc lines.
 */
export function startTor({ tor, dir, logs, name, lines }) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const data = join(dir, "data");
  mkdirSync(data, { recursive: true, mode: 0o700 });
  const logPath = join(logs, `tor-${name}.log`);
  const defaults = join(dir, "torrc-defaults");
  const torrc = join(dir, "torrc");
  writeFileSync(defaults, "");
  writeFileSync(
    torrc,
    [
      `DataDirectory ${torrcValue(data)}`,
      `Log notice file ${torrcValue(logPath)}`,
      "RunAsDaemon 0",
      "ControlPort 0",
      ...lines,
      "",
    ].join("\n"),
  );
  const handle = startBackground(
    tor,
    ["--defaults-torrc", defaults, "-f", torrc],
    join(logs, `tor-${name}.stdout.log`),
  );
  return {
    ...handle,
    torrc,
    torLog: () => (existsSync(logPath) ? readFileSync(logPath, "utf8") : ""),
    bootstrapped: (timeoutMs) =>
      waitFor(
        () => (existsSync(logPath) ? readFileSync(logPath, "utf8") : ""),
        /Bootstrapped 100%/,
        timeoutMs,
        `tor (${name}) bootstrap to 100%`,
        () => !handle.state.exited,
      ),
  };
}

/** The `hostname` file Tor writes into a HiddenServiceDir, once it exists. */
export async function onionHostname(hsDir, timeoutMs, alive) {
  const file = join(hsDir, "hostname");
  const match = await waitFor(
    () => (existsSync(file) ? readFileSync(file, "utf8") : ""),
    /^([a-z2-7]{56}\.onion)\n?$/,
    timeoutMs,
    `onion hostname in ${file}`,
    alive,
  );
  return match[1];
}

/**
 * A well-formed v3 onion host name for a fresh random key (rend-spec-v3,
 * 6: base32(PUBKEY | CHECKSUM | VERSION)). Used only by the rehearsal
 * without Tor, where nothing can reach it: it stands for the address the
 * owner's descriptor would list.
 */
export function syntheticOnionHost() {
  const { publicKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const version = Buffer.from([3]);
  const checksum = createHash("sha3-256")
    .update(Buffer.concat([Buffer.from(".onion checksum"), pub, version]))
    .digest()
    .subarray(0, 2);
  const bytes = Buffer.concat([pub, checksum, version]);
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return `${out}.onion`;
}

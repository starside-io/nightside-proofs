// SPDX-License-Identifier: Apache-2.0 OR MIT
// Reads the nightside CLI's key file, so the npm library can act as the owner
// of keys the CLI made. The JavaScript library has no key generation (its
// README, "Limits of this version"), so a stranger would do exactly this: the
// key file's format is the CDDL in the nightside-cli README ("Key file").
//
//   key-file = { 1 => 1, 2 => { -19 => ed25519 seed, -50 => ml-dsa-87 seed },
//                3 => [+ { 1 => kid, 2 => { suite-id => seed }, 3 => { suite-id => pub } }] }

import { readFileSync } from "node:fs";
import { fail } from "./util.mjs";

/** Suite ids from the spec's registry (spec/schema.md). */
const SUITES = new Map([
  [0x0051, "mlkem1024-p384"],
  [0x647a, "xwing"],
]);

/** A small strict CBOR decoder: integers, byte and text strings, arrays, maps. */
function decode(bytes) {
  let at = 0;
  const byte = () => {
    if (at >= bytes.length) {
      fail("key file: truncated CBOR");
    }
    return bytes[at++];
  };
  const argument = (info) => {
    if (info < 24) {
      return info;
    }
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (size === undefined) {
      fail(`key file: unsupported CBOR additional info ${info}`);
    }
    let value = 0n;
    for (let i = 0; i < size; i++) {
      value = (value << 8n) | BigInt(byte());
    }
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      fail("key file: integer too large");
    }
    return Number(value);
  };
  const item = () => {
    const first = byte();
    const major = first >> 5;
    const n = argument(first & 0x1f);
    switch (major) {
      case 0:
        return n;
      case 1:
        return -1 - n;
      case 2: {
        const out = bytes.subarray(at, at + n);
        if (out.length !== n) {
          fail("key file: truncated byte string");
        }
        at += n;
        return new Uint8Array(out);
      }
      case 3: {
        const out = bytes.subarray(at, at + n);
        at += n;
        return new TextDecoder("utf-8", { fatal: true }).decode(out);
      }
      case 4:
        return Array.from({ length: n }, () => item());
      case 5: {
        const map = new Map();
        for (let i = 0; i < n; i++) {
          const key = item();
          map.set(key, item());
        }
        return map;
      }
      default:
        return fail(`key file: unsupported CBOR major type ${major}`);
    }
  };
  const value = item();
  if (at !== bytes.length) {
    fail("key file: trailing bytes");
  }
  return value;
}

/**
 * The owner's signing seeds and every device key of a CLI key file, in the
 * shapes `@starside-io/nightside/open` takes (OwnerSigningKey, OwnerKey[]).
 */
export function readKeyFile(path) {
  const top = decode(new Uint8Array(readFileSync(path)));
  if (!(top instanceof Map) || top.get(1) !== 1) {
    fail("key file: not version 1");
  }
  const seeds = top.get(2);
  const owner = { ed25519Seed: seeds?.get(-19), mlDsa87Seed: seeds?.get(-50) };
  if (!(owner.ed25519Seed instanceof Uint8Array) || !(owner.mlDsa87Seed instanceof Uint8Array)) {
    fail("key file: owner seeds missing");
  }
  const keys = [];
  for (const device of top.get(3) ?? []) {
    const kid = device.get(1);
    for (const [id, seed] of device.get(2)) {
      const suite = SUITES.get(id);
      if (suite === undefined) {
        fail(`key file: unknown suite id ${id}`);
      }
      keys.push({ kid, suite, privateKey: seed });
    }
  }
  if (keys.length === 0) {
    fail("key file: no device keys");
  }
  return { owner, keys };
}

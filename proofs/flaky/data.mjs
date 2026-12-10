// SPDX-License-Identifier: Apache-2.0 OR MIT
// The flaky proof's data: a large file generated from a seed without
// holding it in memory, sample windows of it to look for later, the search
// of a store for those windows, and streamed SHA-256 of files. Built-in
// Node modules only.

import { createCipheriv, createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readdirSync, readSync, statfsSync, writeSync } from "node:fs";
import { join } from "node:path";
import { fail } from "../shared/util.mjs";
import { mulberry32 } from "../shared/fault-proxy.mjs";

export const MiB = 1_048_576;
const PIECE = MiB;

/** limits.message for a file of `size`: Padme adds at most 12%, plus tags, header and manifest. */
export const messageLimit = (size) => Math.ceil(size * 1.13) + 4 * MiB;
const WINDOW = 64;

/**
 * The bytes of the source, as an AES-256-CTR keystream under a key derived
 * from the seed: incompressible, reproducible, and never all in memory.
 * Yields pieces of at most 1 MiB.
 */
export function* seededBytes(seed, size, label = "source") {
  const key = createHash("sha256").update(`nightside flaky proof ${label} ${seed}`).digest();
  const cipher = createCipheriv("aes-256-ctr", key, Buffer.alloc(16));
  const zeros = Buffer.alloc(PIECE);
  for (let at = 0; at < size; at += PIECE) {
    yield cipher.update(zeros.subarray(0, Math.min(PIECE, size - at)));
  }
}

/** Offsets of `count` sample windows, each inside one 1 MiB piece. */
function sampleOffsets(seed, size, count) {
  const rng = mulberry32((seed ^ 0x5a5a5a5a) >>> 0);
  const out = new Set();
  while (out.size < Math.min(count, Math.floor(size / WINDOW))) {
    const offset = Math.floor(rng() * (size - WINDOW));
    if ((offset % PIECE) + WINDOW <= PIECE) {
      out.add(offset);
    }
  }
  return [...out].sort((a, b) => a - b);
}

/**
 * Writes the source to `path` (or nothing, with `path` null). Returns its
 * size, SHA-256 and `samples` windows of 64 bytes (offset and bytes) to
 * search for later.
 */
export function writeSource(path, size, seed, { samples = 24, label = "source" } = {}) {
  const fd = path === null ? undefined : openSync(path, "wx", 0o600);
  const hash = createHash("sha256");
  const offsets = sampleOffsets(seed, size, samples);
  const windows = [];
  let at = 0;
  try {
    for (const piece of seededBytes(seed, size, label)) {
      for (const offset of offsets) {
        if (offset >= at && offset + WINDOW <= at + piece.length) {
          windows.push({ offset, bytes: Buffer.from(piece.subarray(offset - at, offset - at + WINDOW)) });
        }
      }
      hash.update(piece);
      if (fd !== undefined) {
        writeSync(fd, piece);
      }
      at += piece.length;
    }
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
  return { size, sha256: hash.digest("hex"), windows };
}

/** SHA-256 and size of a file, read in pieces. */
export function hashFile(path) {
  const fd = openSync(path, "r");
  const hash = createHash("sha256");
  const buffer = Buffer.alloc(8 * MiB);
  let size = 0;
  try {
    for (;;) {
      const n = readSync(fd, buffer, 0, buffer.length, null);
      if (n === 0) {
        break;
      }
      hash.update(buffer.subarray(0, n));
      size += n;
    }
  } finally {
    closeSync(fd);
  }
  return { size, sha256: hash.digest("hex") };
}

/** Every file under `dir`, recursively. */
export function filesUnder(dir) {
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

/**
 * Searches every file under `dir` for each needle, in pieces of 8 MiB that
 * overlap by the longest needle. Returns { files, bytes, hits }, hits being
 * [file, needle index] pairs.
 */
export function searchTree(dir, needles) {
  const longest = Math.max(...needles.map((n) => n.length));
  const buffer = Buffer.alloc(8 * MiB + longest);
  const hits = [];
  let bytes = 0;
  const files = filesUnder(dir);
  for (const file of files) {
    const fd = openSync(file, "r");
    try {
      let keep = 0;
      for (;;) {
        const n = readSync(fd, buffer, keep, 8 * MiB, null);
        if (n === 0) {
          break;
        }
        bytes += n;
        const view = buffer.subarray(0, keep + n);
        needles.forEach((needle, i) => {
          if (view.indexOf(needle) >= 0 && !hits.some(([f, j]) => f === file && j === i)) {
            hits.push([file, i]);
          }
        });
        keep = Math.min(longest - 1, view.length);
        view.copy(buffer, 0, view.length - keep);
      }
    } finally {
      closeSync(fd);
    }
  }
  return { files: files.length, bytes, hits };
}

/** Free bytes for an unprivileged user on the file system holding `dir`. */
export function freeBytes(dir) {
  const s = statfsSync(dir);
  return s.bavail * s.bsize;
}

/** Fails early, with the numbers, when `dir` has less than `need` bytes free. */
export function requireFree(dir, need, what) {
  const free = freeBytes(dir);
  if (free < need) {
    fail(
      `not enough free disk for ${what}: ${(free / 2 ** 30).toFixed(2)} GiB free at ${dir}, ` +
        `${(need / 2 ** 30).toFixed(2)} GiB needed`,
    );
  }
  return free;
}

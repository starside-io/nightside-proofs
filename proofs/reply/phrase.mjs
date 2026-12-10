// SPDX-License-Identifier: Apache-2.0 OR MIT
// The receipt phrase inside the reply proof: a secret of the test. It is
// read from the CLI's standard error, never printed (every line the proof
// prints goes through `mask`), never written to a log or an artifact, and
// searched for in what the sender left behind and in the drop's store.
//
// The token and receipt id are derived as spec/sealing.md S17 says, with
// node:crypto's HKDF-SHA256, and checked against the spec's own example
// before use.

import { createHash, hkdfSync } from "node:crypto";
import { fail } from "../shared/util.mjs";

const RECEIPT_SALT = Buffer.from("nightside v1 receipt");
const TOKEN_INFO = Buffer.from("nightside v1 receipt token");
const ID_PREFIX = Buffer.from("nightside v1 receipt id");
const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

export function base32(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function fromBase32(text) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of text) {
    const v = ALPHABET.indexOf(c);
    if (v < 0) {
      fail(`not base32: ${text}`);
    }
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** The receipt token and receipt id of a phrase (S17). */
export function derive(phrase) {
  const token = Buffer.from(hkdfSync("sha256", Buffer.from(phrase, "ascii"), RECEIPT_SALT, TOKEN_INFO, 32));
  const id = createHash("sha256").update(Buffer.concat([ID_PREFIX, token])).digest();
  return { token, tokenText: base32(token), id };
}

// The s17-listed example of spec/sealing.md, so a wrong derivation fails
// here rather than making the store search look clean.
{
  const d = derive("absurd baffle cable dagger eagle fabric gallery habitat ice jacket");
  if (
    d.token.toString("hex") !== "f1f794655d2d0ff6d7e6f5aba9670885d1c490b4f3588db1d3621bfabb152a1a" ||
    d.tokenText !== "6h3zizk5fuh7nv7g6wv2szyiqxi4jefu6nmi3motmin7voyvfina" ||
    d.id.toString("hex") !== "c3d8aa44c3d69718666c672f15bdfcd72ebb69474a57105b12e3c05a3f9863aa"
  ) {
    fail("the S17 derivation in this proof does not match the spec's example");
  }
}

/** The ten words `send` printed on standard error, or undefined. */
export function phraseFrom(stderr) {
  const m = /^nightside:\s+([a-z]+(?: [a-z]+){9})\s*$/m.exec(stderr);
  return m?.[1];
}

/** `text` with every occurrence of the phrase (any whitespace between words) replaced. */
export function mask(text, phrase) {
  if (phrase === undefined) {
    return text;
  }
  const pattern = new RegExp(phrase.split(" ").join("\\s+"), "gi");
  return String(text).replace(pattern, "[receipt phrase]");
}

/**
 * What must appear in nothing the sender's run left behind and nothing the
 * drop stored: the phrase, every pair of neighbouring words, and the token
 * in bytes and in its text form.
 */
export function needlesOf(phrase) {
  const words = phrase.split(" ");
  const { token, tokenText } = derive(phrase);
  const out = [
    { what: "the phrase", bytes: Buffer.from(phrase) },
    { what: "the receipt token", bytes: token },
    { what: "the receipt token's text form", bytes: Buffer.from(tokenText) },
  ];
  for (let i = 0; i + 1 < words.length; i++) {
    out.push({ what: `words ${i + 1} and ${i + 2} of the phrase`, bytes: Buffer.from(`${words[i]} ${words[i + 1]}`) });
  }
  return out;
}

/** The same phrase with one word replaced by another word of the phrase (still listed). */
export function oneWordChanged(phrase) {
  const words = phrase.split(" ");
  const other = words.findIndex((w) => w !== words[0]);
  if (other < 0) {
    fail("a phrase of ten equal words");
  }
  return [words[other], ...words.slice(1)].join(" ");
}

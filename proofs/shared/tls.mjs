// SPDX-License-Identifier: Apache-2.0 OR MIT
// A throwaway certificate authority and one server certificate for loopback
// (IP 127.0.0.1 and the name localhost), made with node:crypto and a small
// DER writer, so no openssl is needed on any runner. ECDSA P-256 with
// SHA-256, valid for one day. The CA's private key is discarded once the
// server certificate is signed; nothing is written outside the run's folder.

import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

function length(n) {
  if (n < 0x80) {
    return Buffer.from([n]);
  }
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) {
    bytes.unshift(v & 0xff);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, ...content) {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
}

const seq = (...items) => tlv(0x30, ...items);
const set = (...items) => tlv(0x31, ...items);
const octets = (bytes) => tlv(0x04, bytes);
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes);
const bool = (value) => tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
const utf8 = (text) => tlv(0x0c, Buffer.from(text, "utf8"));
const explicit = (n, item) => tlv(0xa0 | n, item);

function integer(bytes) {
  let b = Buffer.from(bytes);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) {
    b = b.subarray(1);
  }
  if (b[0] & 0x80) {
    b = Buffer.concat([Buffer.from([0]), b]);
  }
  return tlv(0x02, b);
}

function oid(text) {
  const parts = text.split(".").map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk = [];
    let v = part;
    do {
      chunk.unshift(v & 0x7f);
      v >>= 7;
    } while (v > 0);
    for (let i = 0; i < chunk.length - 1; i++) {
      chunk[i] |= 0x80;
    }
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

function utcTime(date) {
  const p = (n) => String(n).padStart(2, "0");
  const text =
    p(date.getUTCFullYear() % 100) +
    p(date.getUTCMonth() + 1) +
    p(date.getUTCDate()) +
    p(date.getUTCHours()) +
    p(date.getUTCMinutes()) +
    p(date.getUTCSeconds()) +
    "Z";
  return tlv(0x17, Buffer.from(text, "ascii"));
}

const name = (cn) => seq(set(seq(oid("2.5.4.3"), utf8(cn))));
const ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"));
const extension = (id, critical, value) =>
  critical ? seq(oid(id), bool(true), octets(value)) : seq(oid(id), octets(value));

function certificate({ subject, issuer, publicKey, signingKey, extensions }) {
  const now = Date.now();
  const spki = publicKey.export({ type: "spki", format: "der" });
  const tbs = seq(
    explicit(0, integer([2])),
    integer(Buffer.concat([Buffer.from([0x01]), randomBytes(15)])),
    ECDSA_SHA256,
    name(issuer),
    seq(utcTime(new Date(now - 3_600_000)), utcTime(new Date(now + 86_400_000))),
    name(subject),
    spki,
    explicit(3, seq(...extensions)),
  );
  const signature = sign("sha256", tbs, signingKey);
  return seq(tbs, ECDSA_SHA256, bits(signature));
}

function keyId(publicKey) {
  return createHash("sha1").update(publicKey.export({ type: "spki", format: "der" })).digest();
}

function pem(label, der) {
  const lines = der.toString("base64").match(/.{1,64}/g).join("\n");
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

/** { caPem, certPem, keyPem } for a TLS server on 127.0.0.1 and localhost. */
export function makeLoopbackCertificates() {
  const ca = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const server = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const caName = "nightside-proofs throwaway CA";
  const caId = keyId(ca.publicKey);

  const caCert = certificate({
    subject: caName,
    issuer: caName,
    publicKey: ca.publicKey,
    signingKey: ca.privateKey,
    extensions: [
      extension("2.5.29.19", true, seq(bool(true))),
      extension("2.5.29.15", true, bits(Buffer.from([0x06]), 1)), // keyCertSign, cRLSign
      extension("2.5.29.14", false, octets(caId)),
    ],
  });

  const serverCert = certificate({
    subject: "127.0.0.1",
    issuer: caName,
    publicKey: server.publicKey,
    signingKey: ca.privateKey,
    extensions: [
      extension("2.5.29.19", true, seq()),
      extension("2.5.29.15", true, bits(Buffer.from([0x80]), 7)), // digitalSignature
      extension("2.5.29.37", false, seq(oid("1.3.6.1.5.5.7.3.1"))), // serverAuth
      extension(
        "2.5.29.17",
        false,
        seq(tlv(0x87, Buffer.from([127, 0, 0, 1])), tlv(0x82, Buffer.from("localhost", "ascii"))),
      ),
      extension("2.5.29.14", false, octets(keyId(server.publicKey))),
      extension("2.5.29.35", false, seq(tlv(0x80, caId))),
    ],
  });

  return {
    caPem: pem("CERTIFICATE", caCert),
    certPem: pem("CERTIFICATE", serverCert),
    keyPem: server.privateKey.export({ type: "pkcs8", format: "pem" }),
  };
}

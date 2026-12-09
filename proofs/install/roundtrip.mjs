// SPDX-License-Identifier: Apache-2.0 OR MIT
// The install proof's check of one installed `nightside`, with no network:
//
//   node proofs/install/roundtrip.mjs [--bin PATH] [--version X] [--channel NAME]
//
// 1. `nightside --version` prints exactly `nightside X` and nothing else.
// 2. `nightside init --dir` makes an owner key in this run's folder (never
//    the home folder), and `nightside descriptor` signs a descriptor.
// 3. For each launch suite, `nightside seal` seals a UTF-8 message, sender
//    details and a binary file to it, pinned to the descriptor's
//    fingerprint, and `nightside open` opens it: every part must equal the
//    input byte for byte.
// 4. Opening with another owner's key fails and writes nothing.
//
// --bin defaults to `nightside` on PATH.

import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { initKey, makeCli, makeDescriptor } from "../shared/cli.mjs";
import { bytesEqual, check, runMain, step, versionUnderTest, workDir } from "../shared/util.mjs";

const { values } = parseArgs({
  options: {
    bin: { type: "string", default: "nightside" },
    version: { type: "string" },
    channel: { type: "string", default: "local" },
  },
});

const MESSAGE = "Meet at the north gate at nine.\nNacht, Nuit, 夜, \u{1F319}\n";
const FROM = "Proof sender, proof at example dot com";

runMain(`install round trip (${values.channel})`, async () => {
  const version = versionUnderTest(values.version);
  const cli = makeCli(values.bin);
  const work = workDir(`install-${values.channel}`);
  console.log(`nightside: ${cli.describe}\nversion under test: ${version}\nworking folder: ${work}`);

  step("Version");
  const v = cli.call(["--version"]);
  const printed = v.stdout.toString();
  check(
    printed === `nightside ${version}\n` || printed === `nightside ${version}\r\n`,
    `--version prints exactly "nightside ${version}" (printed ${JSON.stringify(printed)})`,
  );
  check(v.stderr.length === 0, "--version writes nothing to standard error");

  step("Owner key and descriptor, in this run's folder");
  const key = initKey(cli, join(work, "keys"));
  check(existsSync(key), `key file written at ${key}`);
  const { path: descriptor, fingerprint } = makeDescriptor(cli, {
    key,
    out: join(work, "descriptor.cbor"),
    address: "https://drop.example.com/v1",
  });
  check(/^[a-z2-7]{52}$/.test(fingerprint), `descriptor fingerprint ${fingerprint}`);
  check(
    cli.text(["fingerprint", key]).trim() === fingerprint,
    "the key file and the descriptor have the same owner fingerprint",
  );

  const messageFile = join(work, "message.txt");
  const attachment = join(work, "attachment.bin");
  const attachmentBytes = randomBytes(4096);
  writeFileSync(messageFile, MESSAGE, "utf8");
  writeFileSync(attachment, attachmentBytes);

  for (const suite of ["mlkem1024-p384", "xwing"]) {
    step(`Seal and open, suite ${suite}`);
    const envelope = join(work, `envelope-${suite}.bin`);
    cli.text([
      "seal",
      "--to",
      descriptor,
      "--out",
      envelope,
      "--fingerprint",
      fingerprint,
      "--suite",
      suite,
      "--from",
      FROM,
      "--message",
      messageFile,
      "--file",
      attachment,
    ]);
    check(existsSync(envelope), "seal wrote the envelope");
    const sealedBytes = readFileSync(envelope);
    check(
      !sealedBytes.includes(Buffer.from("north gate")),
      "the envelope does not carry the message in the clear",
    );

    const out = join(work, `opened-${suite}`);
    const manifest = cli.text(["open", envelope, "--out-dir", out, "--key", key]);
    check(
      bytesEqual(readFileSync(join(out, "part-1")), Buffer.from(MESSAGE, "utf8")),
      "part-1 equals the message byte for byte",
    );
    check(bytesEqual(readFileSync(join(out, "part-2")), attachmentBytes), "part-2 equals the file byte for byte");
    check(manifest.includes(JSON.stringify(FROM)), "the printed manifest carries the sender details");
    check(manifest.includes('"attachment.bin"'), "the printed manifest names the file");
  }

  step("Another owner's key cannot open it");
  const otherKey = initKey(cli, join(work, "other-keys"));
  const refusedOut = join(work, "refused");
  const refused = cli.call(
    ["open", join(work, "envelope-xwing.bin"), "--out-dir", refusedOut, "--key", otherKey],
    { allowFailure: true },
  );
  check(refused.status === 1, `open with another key exits 1 (exit ${refused.status})`);
  check(
    /^nightside: /.test(refused.stderr.toString()),
    `the error is one "nightside: ..." line (${refused.stderr.toString().trim()})`,
  );
  check(
    !existsSync(refusedOut) || readdirSync(refusedOut).length === 0,
    "no part file was written",
  );
});

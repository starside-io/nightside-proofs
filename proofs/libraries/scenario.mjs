// SPDX-License-Identifier: Apache-2.0 OR MIT
// The libraries proof's scenario. run.mjs starts it in a child node with
// NODE_EXTRA_CA_CERTS set to the run's throwaway CA; every library is
// imported from the clean project run.mjs installed, never from here.
//
// 1. The CLI makes an owner key and a descriptor naming
//    https://127.0.0.1:PORT/v1, and @starside-io/nightside-drop's
//    createDrop serves it in this process, over node:https with the
//    run's certificate.
// 2. @starside-io/nightside-carrier-http getDescriptor fetches and verifies
//    the descriptor (pinned fingerprint); @starside-io/nightside seals a
//    message, sender details and a file; carrier-http send posts it.
// 3. carrier-http inbox lists it, fetchMessage fetches it (same bytes as
//    sent), @starside-io/nightside open opens it with the key file's keys
//    (plaintext, sender details and file equal byte for byte), ack deletes
//    it, and the inbox is then empty.
// 4. A wrong fingerprint is refused by getDescriptor and seal.
// 5. Cross checks, both suites: sealed by the library, opened by the CLI;
//    sealed by the CLI, opened by the library.

import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { initKey, makeCli, makeDescriptor } from "../shared/cli.mjs";
import { startDropHost } from "../shared/https-host.mjs";
import { readKeyFile } from "../shared/keyfile.mjs";
import { bytesEqual, check, fail, importFrom, runMain, step } from "../shared/util.mjs";

const { values } = parseArgs({
  options: {
    project: { type: "string" },
    work: { type: "string" },
    tls: { type: "string" },
    cli: { type: "string" },
  },
});

const MESSAGE = "Meet at the north gate at nine.\nNacht, Nuit, 夜, \u{1F319}\n";
const FROM = "Proof sender, proof at example dot com";

/** Expects `promise` to reject with a NightsideError of `code`. */
async function rejectsWith(promise, NightsideError, code, what) {
  try {
    await promise;
  } catch (e) {
    check(e instanceof NightsideError && e.code === code, `${what} rejects with ${code} (got ${e?.code ?? e})`);
    return;
  }
  fail(`${what} did not reject`);
}

runMain("libraries scenario", async () => {
  const { project, work } = values;
  const [command, ...prefix] = JSON.parse(values.cli);
  const cli = makeCli(command, prefix);
  const tls = {
    certPem: readFileSync(join(values.tls, "cert.pem")),
    keyPem: readFileSync(join(values.tls, "key.pem")),
  };

  const nightside = await importFrom(project, "@starside-io/nightside");
  const sealApi = await importFrom(project, "@starside-io/nightside/seal");
  const openApi = await importFrom(project, "@starside-io/nightside/open");
  const carrier = await importFrom(project, "@starside-io/nightside-carrier-http");
  const dropApi = await importFrom(project, "@starside-io/nightside-drop");
  check(
    typeof carrier.getDescriptor === "function" && carrier.getDescriptor === nightside.getDescriptor,
    "carrier-http re-exports the carrier of @starside-io/nightside",
  );

  const host = await startDropHost(tls);
  try {
    step(`Drop in process over TLS at ${host.origin}`);
    const address = `${host.origin}/v1`;
    const key = initKey(cli, join(work, "keys"));
    const descriptor = makeDescriptor(cli, { key, out: join(work, "descriptor.cbor"), address });
    const descriptorBytes = new Uint8Array(readFileSync(descriptor.path));
    const store = dropApi.memoryStore();
    host.attach(await dropApi.createDrop({ descriptor: descriptorBytes, store }));
    check(true, `createDrop serves the descriptor for ${address}`);

    step("Sender: getDescriptor, seal, send");
    const drop = await carrier.getDescriptor(address, { fingerprint: descriptor.fingerprint });
    check(drop.fingerprint === descriptor.fingerprint, "getDescriptor verified the pinned fingerprint");
    check(bytesEqual(drop.bytes, descriptorBytes), "the fetched descriptor is the one the CLI signed");
    check(drop.addresses.length === 1 && drop.addresses[0] === address, `the drop's address is ${address}`);
    const fileBytes = new Uint8Array(randomBytes(3000));
    const sealed = await sealApi.seal(drop, {
      message: MESSAGE,
      from: FROM,
      files: [{ name: "evidence.bin", bytes: fileBytes }],
      fingerprint: descriptor.fingerprint,
    });
    check(sealed.envelope.length > 0 && sealed.id.length === 32, "seal returned an envelope and a 32-byte id");
    const sent = await carrier.send(drop, sealed);
    check(bytesEqual(sent.id, sealed.id), `send committed envelope ${sent.idText}`);

    step("Owner: inbox, fetchMessage, open, ack");
    const { owner, keys } = readKeyFile(key);
    const page = await carrier.inbox(drop, owner, { all: true });
    check(
      page.entries.length === 1 && page.entries[0].idText === sent.idText,
      "inbox lists exactly the sent envelope",
    );
    check(page.entries[0].size === sealed.envelope.length, "the listed size is the envelope's");
    const fetched = await carrier.fetchMessage(drop, owner, page.entries[0].id);
    check(bytesEqual(fetched, sealed.envelope), "fetchMessage returns the sent bytes");
    const opened = await openApi.open(fetched, keys);
    check(bytesEqual(opened.id, sealed.id), "open: the envelope id matches");
    check(opened.type === "contact/v1", "open: type contact/v1");
    check(opened.from === FROM, "open: the sender details match");
    check(opened.body === 1, "open: part 1 is the body");
    check(opened.parts.length === 2, "open: two parts");
    check(
      bytesEqual(opened.parts[0].bytes, Buffer.from(MESSAGE, "utf8")) && opened.parts[0].kind === "text",
      "open: the message equals the plaintext byte for byte",
    );
    check(
      bytesEqual(opened.parts[1].bytes, fileBytes) && opened.parts[1].name === "evidence.bin",
      "open: the file equals the plaintext byte for byte, under its name",
    );
    await carrier.ack(drop, owner, [page.entries[0].id]);
    const after = await carrier.inbox(drop, owner, { all: true });
    check(after.entries.length === 0, "after ack the inbox is empty");

    step("A wrong fingerprint is refused");
    const other = makeDescriptor(cli, {
      key: initKey(cli, join(work, "other-keys")),
      out: join(work, "other-descriptor.cbor"),
      address,
    });
    await rejectsWith(
      carrier.getDescriptor(address, { fingerprint: other.fingerprint }),
      nightside.NightsideError,
      "fingerprint-mismatch",
      "getDescriptor with another owner's fingerprint",
    );
    await rejectsWith(
      sealApi.seal(drop, { message: MESSAGE, fingerprint: other.fingerprint }),
      nightside.NightsideError,
      "fingerprint-mismatch",
      "seal with another owner's fingerprint",
    );

    for (const suite of ["mlkem1024-p384", "xwing"]) {
      step(`Cross check, suite ${suite}: library seals, CLI opens`);
      const libSealed = await sealApi.seal(drop, {
        message: MESSAGE,
        from: FROM,
        files: [{ name: "evidence.bin", bytes: fileBytes }],
        suite,
      });
      const envelopePath = join(work, `library-${suite}.envelope`);
      writeFileSync(envelopePath, libSealed.envelope);
      const outDir = join(work, `cli-opened-${suite}`);
      const manifest = cli.text(["open", envelopePath, "--out-dir", outDir, "--key", key]);
      check(
        bytesEqual(readFileSync(join(outDir, "part-1")), Buffer.from(MESSAGE, "utf8")),
        "nightside open: part-1 equals the message",
      );
      check(bytesEqual(readFileSync(join(outDir, "part-2")), fileBytes), "nightside open: part-2 equals the file");
      check(manifest.includes(JSON.stringify(FROM)), "nightside open: the manifest shows the sender details");

      step(`Cross check, suite ${suite}: CLI seals, library opens`);
      const inputs = join(work, `cli-inputs-${suite}`);
      mkdirSync(inputs);
      writeFileSync(join(inputs, "message.txt"), MESSAGE, "utf8");
      writeFileSync(join(inputs, "evidence.bin"), fileBytes);
      const cliEnvelope = join(work, `cli-${suite}.envelope`);
      cli.text([
        "seal",
        "--to",
        descriptor.path,
        "--out",
        cliEnvelope,
        "--fingerprint",
        descriptor.fingerprint,
        "--suite",
        suite,
        "--from",
        FROM,
        "--message",
        join(inputs, "message.txt"),
        "--file",
        join(inputs, "evidence.bin"),
      ]);
      const libOpened = await openApi.open(new Uint8Array(readFileSync(cliEnvelope)), keys);
      check(
        bytesEqual(libOpened.parts[0].bytes, Buffer.from(MESSAGE, "utf8")),
        "library open: the message equals the plaintext",
      );
      check(
        bytesEqual(libOpened.parts[1].bytes, fileBytes) && libOpened.parts[1].name === "evidence.bin",
        "library open: the file equals the plaintext, under its name",
      );
      check(libOpened.from === FROM, "library open: the sender details match");
    }
  } finally {
    await host.stop();
  }
});

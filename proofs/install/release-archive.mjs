// SPDX-License-Identifier: Apache-2.0 OR MIT
// The GitHub release archive channel of the install proof:
//
//   node proofs/install/release-archive.mjs [--version X] [--target TRIPLE]
//
// 1. Downloads the archive for this machine's target and SHA256SUMS from
//    the release v<X> of starside-io/nightside with `gh release download`.
// 2. The archive's SHA-256 must equal its line in SHA256SUMS.
// 3. `gh attestation verify <archive> --repo starside-io/nightside` must
//    pass (a GitHub build attestation from that repository).
// 4. Extracts it; the binary's SHA-256 must equal its line in SHA256SUMS.
// 5. Runs roundtrip.mjs on the extracted binary.
//
// Needs `gh` on PATH and a token in GH_TOKEN (or a logged-in gh) for the
// attestation lookup. --target defaults to this machine's.

import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { check, fail, runMain, runOk, sha256Hex, step, versionUnderTest, workDir } from "../shared/util.mjs";

const REPO = "starside-io/nightside";

const TARGETS = {
  "darwin-arm64": "aarch64-apple-darwin",
  "darwin-x64": "x86_64-apple-darwin",
  "linux-arm64": "aarch64-unknown-linux-musl",
  "linux-x64": "x86_64-unknown-linux-musl",
  "win32-arm64": "aarch64-pc-windows-msvc",
  "win32-x64": "x86_64-pc-windows-msvc",
};

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    target: { type: "string" },
  },
});

/** SHA256SUMS lines as a map from name to hex digest. */
function readSums(path) {
  const sums = new Map();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const m = line.match(/^([0-9a-f]{64}) [ *]?(.+)$/);
    if (m) {
      sums.set(m[2].trim(), m[1]);
    }
  }
  return sums;
}

/** Windows' own bsdtar reads zip; a Git for Windows tar earlier on PATH does not. */
function tarCommand() {
  if (process.platform === "win32") {
    const system = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe");
    if (existsSync(system)) {
      return system;
    }
  }
  return "tar";
}

function findFile(dir, name) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      const inner = findFile(full, name);
      if (inner !== undefined) {
        return inner;
      }
    } else if (entry === name) {
      return full;
    }
  }
  return undefined;
}

runMain("release archive", async () => {
  const version = versionUnderTest(values.version);
  const target = values.target ?? TARGETS[`${process.platform}-${process.arch}`];
  if (target === undefined) {
    fail(`no release target for ${process.platform}-${process.arch}`);
  }
  const windows = target.includes("windows");
  const archive = `nightside-cli-${target}.${windows ? "zip" : "tar.gz"}`;
  const binaryName = windows ? "nightside.exe" : "nightside";
  const work = workDir(`release-${target}`);
  const download = join(work, "download");
  console.log(`release v${version}, target ${target}\nworking folder: ${work}`);

  step("Download from the GitHub release");
  runOk("gh", [
    "release",
    "download",
    `v${version}`,
    "--repo",
    REPO,
    "--pattern",
    archive,
    "--pattern",
    "SHA256SUMS",
    "--dir",
    download,
  ]);
  const archivePath = join(download, archive);
  check(existsSync(archivePath), `downloaded ${archive}`);

  step("SHA256SUMS");
  const sums = readSums(join(download, "SHA256SUMS"));
  const expectedArchive = sums.get(archive);
  check(expectedArchive !== undefined, `SHA256SUMS lists ${archive}`);
  const actualArchive = sha256Hex(readFileSync(archivePath));
  check(actualArchive === expectedArchive, `archive sha256 ${actualArchive} matches SHA256SUMS`);

  step("GitHub build attestation");
  const verified = runOk("gh", ["attestation", "verify", archivePath, "--repo", REPO, "--format", "json"]);
  const attestations = JSON.parse(verified);
  check(attestations.length > 0, `gh attestation verify --repo ${REPO} passed`);
  const subjects = attestations.flatMap((a) => a.verificationResult?.statement?.subject ?? []);
  check(
    subjects.some((s) => s.name === archive && s.digest?.sha256 === actualArchive),
    "an attestation names this archive and its sha256",
  );
  const signer = attestations[0].verificationResult?.signature?.certificate?.buildSignerURI ?? "";
  console.log(`      signer: ${signer}`);

  step("Extract and check the binary");
  const extracted = join(work, "extracted");
  mkdirSync(extracted, { recursive: true });
  runOk(tarCommand(), ["-xf", archivePath, "-C", extracted]);
  const binary = findFile(extracted, binaryName);
  check(binary !== undefined, `the archive holds ${binaryName}`);
  const binaryKey = `nightside-cli-${target}/${binaryName}`;
  const expectedBinary = sums.get(binaryKey);
  check(expectedBinary !== undefined, `SHA256SUMS lists ${binaryKey}`);
  check(
    sha256Hex(readFileSync(binary)) === expectedBinary,
    "the extracted binary's sha256 matches SHA256SUMS",
  );
  if (!windows) {
    chmodSync(binary, 0o755);
  }

  step("Round trip with the extracted binary");
  const roundtrip = fileURLToPath(new URL("./roundtrip.mjs", import.meta.url));
  const out = runOk(process.execPath, [
    roundtrip,
    "--bin",
    binary,
    "--version",
    version,
    "--channel",
    `release-${target}`,
  ]);
  process.stdout.write(out.replace(/^/gm, "    "));
});

// SPDX-License-Identifier: Apache-2.0 OR MIT
// The libraries proof:
//
//   node proofs/libraries/run.mjs [--version X] [--cli PATH]
//
// 1. A clean npm project in this run's folder installs the four libraries
//    from the registry with --ignore-scripts; nothing outside @starside-io
//    may be installed or locked, and each is at the version under test.
// 2. The CLI (needed for the owner key and descriptor, which the JS library
//    cannot make): --cli PATH, else @starside-io/nightside-cli installed from
//    npm into its own clean folder, with the same scope check.
// 3. A throwaway CA and loopback server certificate are made, and
//    scenario.mjs runs in a child node with NODE_EXTRA_CA_CERTS set to that
//    CA, so the libraries reach the drop over real, verified TLS.

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { cliFor } from "../shared/cli.mjs";
import { makeLoopbackCertificates } from "../shared/tls.mjs";
import {
  check,
  checkOnlyScope,
  installedVersion,
  installProject,
  run,
  runMain,
  step,
  versionUnderTest,
  workDir,
} from "../shared/util.mjs";

export const LIBRARIES = [
  "@starside-io/nightside",
  "@starside-io/nightside-carrier-http",
  "@starside-io/nightside-drop",
  "@starside-io/nightside-form",
];

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    cli: { type: "string" },
  },
});

runMain("libraries", async () => {
  const version = versionUnderTest(values.version);
  const work = workDir("libraries");
  console.log(`node ${process.version} on ${process.platform}-${process.arch}\nversion under test: ${version}\nworking folder: ${work}`);

  step("Install the four libraries from the registry, --ignore-scripts");
  const project = join(work, "project");
  installProject(
    project,
    LIBRARIES.map((name) => `${name}@${version}`),
  );
  checkOnlyScope(project, "@starside-io");
  for (const name of LIBRARIES) {
    check(installedVersion(project, name) === version, `${name} is ${version}`);
  }

  const cli = cliFor(values.cli, work, version);
  console.log(`  nightside: ${cli.describe}`);

  step("Throwaway CA and loopback certificate");
  const tls = makeLoopbackCertificates();
  const tlsDir = join(work, "tls");
  mkdirSync(tlsDir, { mode: 0o700 });
  writeFileSync(join(tlsDir, "ca.pem"), tls.caPem);
  writeFileSync(join(tlsDir, "cert.pem"), tls.certPem);
  writeFileSync(join(tlsDir, "key.pem"), tls.keyPem, { mode: 0o600 });
  check(true, `CA and server certificate for 127.0.0.1 written to ${tlsDir}`);

  step("Scenario, in a child node that also trusts that CA");
  const scenario = fileURLToPath(new URL("./scenario.mjs", import.meta.url));
  const [command, prefix] = cli.spec;
  const result = run(
    process.execPath,
    [
      scenario,
      "--project",
      project,
      "--work",
      work,
      "--tls",
      tlsDir,
      "--cli",
      JSON.stringify([command, ...prefix]),
    ],
    {
      stdio: ["ignore", "inherit", "inherit"],
      env: { ...process.env, NODE_EXTRA_CA_CERTS: join(tlsDir, "ca.pem") },
    },
  );
  check(result.status === 0, "the scenario passed");
});

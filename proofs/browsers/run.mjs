// SPDX-License-Identifier: Apache-2.0 OR MIT
// The browsers proof:
//
//   node proofs/browsers/run.mjs [--version X] [--cli PATH] [--browsers chromium,firefox,webkit]
//
// 1. A clean npm project in this run's folder installs
//    @starside-io/nightside-form, @starside-io/nightside-drop and
//    @starside-io/nightside from the registry with --ignore-scripts; nothing
//    outside @starside-io may be installed or locked.
// 2. The CLI, as in the libraries proof (--cli PATH, else from npm).
// 3. A throwaway CA and a server certificate for 127.0.0.1 and localhost;
//    scenario.mjs runs in a child node with NODE_EXTRA_CA_CERTS set to it.
//
// Playwright comes from this repository's devDependencies, with its
// browsers installed by `npx playwright install` (PLAYWRIGHT_BROWSERS_PATH
// is honoured).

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

const PACKAGES = ["@starside-io/nightside-form", "@starside-io/nightside-drop", "@starside-io/nightside"];

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    cli: { type: "string" },
    browsers: { type: "string", default: "chromium,firefox,webkit" },
  },
});

runMain("browsers", async () => {
  const version = versionUnderTest(values.version);
  const work = workDir("browsers");
  console.log(`node ${process.version} on ${process.platform}-${process.arch}\nversion under test: ${version}\nworking folder: ${work}`);

  step("Install the form, the drop and the library from the registry, --ignore-scripts");
  const project = join(work, "project");
  installProject(
    project,
    PACKAGES.map((name) => `${name}@${version}`),
  );
  checkOnlyScope(project, "@starside-io");
  for (const name of PACKAGES) {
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
  check(true, `CA and server certificate for 127.0.0.1 and localhost written to ${tlsDir}`);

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
      "--browsers",
      values.browsers,
    ],
    {
      stdio: ["ignore", "inherit", "inherit"],
      env: { ...process.env, NODE_EXTRA_CA_CERTS: join(tlsDir, "ca.pem") },
    },
  );
  check(result.status === 0, "the scenario passed");
});

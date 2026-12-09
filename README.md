# nightside-proofs

Real-world proofs for [Nightside](https://github.com/starside-io/nightside), the protocol for sealed drops: a sender encrypts to an owner's keys, a carrier moves the sealed bytes, and only the owner opens them.

A proof here ships nothing. It is a test that shows a set of published Nightside packages works in a real situation: a fresh machine, a clean npm project, a real browser.

## The rule

Proofs live apart from the library and use Nightside only the way a stranger would, through the published artifacts:

- `brew install starside-io/tap/nightside`
- `npm install -g @starside-io/nightside-cli`
- `cargo install nightside-cli` (Rust 1.94 or newer)
- the GitHub release archives at https://github.com/starside-io/nightside/releases
- the npm libraries `@starside-io/nightside`, `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop` and `@starside-io/nightside-form`

Never a path into the Nightside source tree, never a git dependency. Where a package behaves differently from its README, the proof fails rather than working around it.

## Proofs

| Proof | What it shows | Packages | Where it runs |
|---|---|---|---|
| [install](proofs/install/) | Each install channel gives a `nightside` that prints exactly `nightside <version>` and passes an offline round trip: `init` into a temp folder, `descriptor`, `seal` (both suites, message, sender details and a file, fingerprint pinned), `open`, every part equal byte for byte, and another owner's key refused. The release archive must also match `SHA256SUMS` (archive and binary) and pass `gh attestation verify --repo starside-io/nightside`. | `@starside-io/nightside-cli` (npm), `nightside-cli` (crates.io), the Homebrew tap, the GitHub release | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, `macos-15-intel`, `windows-2022`, `windows-11-arm`. npm, cargo and release on all six; Homebrew on both macOS and on `ubuntu-24.04` (Homebrew on Linux) |
| [libraries](proofs/libraries/) | A clean project installs the four libraries with `--ignore-scripts` and nothing outside `@starside-io` lands. The drop handler runs in process behind real TLS on loopback; the libraries fetch and verify the descriptor (pinned fingerprint), seal, send, list, fetch (same bytes), open (message, sender details and file equal byte for byte), acknowledge (inbox empty after). A wrong fingerprint is refused. Cross check, both suites: sealed by the library and opened by the CLI, sealed by the CLI and opened by the library. | the four libraries, plus `@starside-io/nightside-cli` from npm for the owner key and descriptor | the same six runners, Node 22 and Node 26 |
| [browsers](proofs/browsers/) | `<nightside-form>`, served as the package's one-file script and wasm with the SRI integrity from `dist/nightside-form.json`, seals and sends in a real browser to a drop over TLS; the owner reads the message back with `@starside-io/nightside` and it equals what was typed, sender details and attached file included. The page talks only to its own origin and the drop's; no cookies, localStorage, sessionStorage, IndexedDB or Cache API entries remain; a wrong `fingerprint` attribute is refused with no POST; a tampered wasm file is refused with no POST; the drop's store never holds plaintext. | `@starside-io/nightside-form`, `@starside-io/nightside-drop`, `@starside-io/nightside`, `@starside-io/nightside-cli` | `ubuntu-24.04` with Chromium, Firefox and WebKit through Playwright |

Each workflow in `.github/workflows/` runs on `workflow_dispatch` (input `version`, default `0.1.0`), weekly on Monday, and on a `repository_dispatch` of type `nightside-release` whose `client_payload.version` names the version to test. The version under test is one value used everywhere; the scripts refuse anything that is not a version number. No secrets are needed: the release proof's attestation check uses the workflow's own read-only token.

## Status

None of the workflows has run in CI yet: they run once this repository is pushed. Until then, what is known is what ran on one Apple Silicon Mac (macOS, arm64, Node 26 and Node 24):

| Proof | Run locally | Not run yet |
|---|---|---|
| install | Homebrew, npm (global install into a temp prefix), cargo (`cargo +1.94.0 install --root` into a temp folder) and the release archive (`aarch64-apple-darwin`, `SHA256SUMS`, `gh attestation verify`): all passed | every cell that is not macOS arm64: Linux x64 and arm64, macOS x64, Windows x64 and arm64, and Homebrew on Linux |
| libraries | Node 26 (CLI from npm) and Node 24 (CLI from Homebrew): passed | Node 22 anywhere; every OS but macOS arm64 |
| browsers | Chromium, Firefox and WebKit on macOS: passed | all three on `ubuntu-24.04`, where CI runs them |

## TLS on loopback

The 0.1 form takes only an `https` drop address (plain `http` only on `.onion`), and so does `getDescriptor` in `@starside-io/nightside`. The upstream contact form demo bridges that with a page-side fetch wrapper and the CLI's `--insecure-plain-http-loopback`. These proofs use real TLS instead, because it is close to how a site runs:

- `proofs/shared/tls.mjs` makes a throwaway CA and one server certificate for `127.0.0.1` and `localhost` with `node:crypto` (ECDSA P-256, valid one day). No openssl, so it works the same on every runner. The CA's private key is never written.
- The drop (`createDrop` from `@starside-io/nightside-drop`) is served over `node:https` with that certificate on `127.0.0.1` and a free port, through the handler's `handle(raw)` interface, as the package's own `dist/serve.js` does over `node:http`.
- Node trusts the CA through `NODE_EXTRA_CA_CERTS`, set on a child process, so the libraries verify the certificate for real.
- The browsers do not have the CA installed (installing a CA into three browsers' own stores is not portable). Each Playwright context uses `ignoreHTTPSErrors`: the connection is still TLS and both origins are still `https`, with real CORS between them, but the browser does not check the certificate chain. This is the one test-only setting in the browser proof.
- The CLI's HTTP client trusts only its bundled roots, so it cannot reach this drop. The proofs use the CLI for `init`, `descriptor`, `fingerprint`, `seal` and `open` (all offline) and the npm libraries for everything over the network.

The owner key comes from `nightside init`, because the JavaScript library has no key generation. The library proofs read the key file with a small decoder written from the CDDL in the `nightside-cli` README (`proofs/shared/keyfile.mjs`).

## Running locally

Node 22 or newer, npm, and for each channel the tool it needs. Every run writes only to a new folder under `tmp/` (git-ignored), or under `PROOF_TMP` if set. Set `NIGHTSIDE_VERSION` or pass `--version` to test another version. Local servers bind to `127.0.0.1` on a free port and are stopped by the script that started them.

npm commands in the scripts run with `NPM_CONFIG_USERCONFIG` pointed at the null device, so no user `.npmrc` is read. Do the same for any npm command you type by hand below.

### install

```
# the nightside on your PATH, however it was installed
node proofs/install/roundtrip.mjs

# a specific binary, for example an npm global install into a temp prefix
NPM_CONFIG_USERCONFIG=/dev/null npm install -g --prefix "$PWD/tmp/npm-prefix" @starside-io/nightside-cli@0.1.0
node proofs/install/roundtrip.mjs --bin "$PWD/tmp/npm-prefix/bin/nightside" --channel npm

# cargo into a temp root
cargo +1.94.0 install nightside-cli --version 0.1.0 --locked --root "$PWD/tmp/cargo-root"
node proofs/install/roundtrip.mjs --bin "$PWD/tmp/cargo-root/bin/nightside" --channel cargo

# the GitHub release archive for this machine (needs gh, logged in or GH_TOKEN)
node proofs/install/release-archive.mjs
```

### libraries

```
node proofs/libraries/run.mjs                      # CLI from npm, in its own clean folder
node proofs/libraries/run.mjs --cli "$(command -v nightside)"
```

### browsers

```
NPM_CONFIG_USERCONFIG=/dev/null npm ci --ignore-scripts
PLAYWRIGHT_BROWSERS_PATH="$PWD/tmp/ms-playwright" npx playwright install chromium firefox webkit
PLAYWRIGHT_BROWSERS_PATH="$PWD/tmp/ms-playwright" node proofs/browsers/run.mjs --browsers chromium,firefox,webkit
```

On Linux, `npx playwright install --with-deps` also installs the system libraries the browsers need.

## Dependencies

The proof scripts use built-in Node modules only. The one dev dependency:

| Package | Version | Why |
|---|---|---|
| `playwright` | 1.65.2 (exact) | Drives Chromium, Firefox and WebKit from one script, which the browser proof needs to show the form works in all three engines. Used as a library (no test runner). Its only dependency is `playwright-core` at the same version. |

The Nightside packages under test are never dependencies of this repository: each proof installs them from the registry into a fresh folder at run time.

## Layout

```
proofs/
  shared/      helpers: running commands, clean npm installs, the scope check,
               the CLI wrapper, the key file reader, TLS certificates, HTTPS hosts
  install/     roundtrip.mjs, release-archive.mjs
  libraries/   run.mjs (install, then scenario.mjs in a child node)
  browsers/    run.mjs (install, then scenario.mjs in a child node)
.github/workflows/
  install.yml, libraries.yml, browsers.yml
```

## License

Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).

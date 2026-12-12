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
- from 0.2, the drop image `ghcr.io/starside-io/nightside-drop:<version>` and `cargo install nightside-drop`

Never a path into the Nightside source tree, never a git dependency. The one exception is a developer switch for rehearsals, which proves nothing (see [the onion proof](#the-developer-switch-a-rehearsal-not-a-proof)). Where a package behaves differently from its README, the proof fails rather than working around it.

## Proofs

| Proof | What it shows | Packages | Where it runs |
|---|---|---|---|
| [install](proofs/install/) | Each install channel gives a `nightside` that prints exactly `nightside <version>` and passes an offline round trip: `init` into a temp folder, `descriptor`, `seal` (both suites, message, sender details and a file, fingerprint pinned), `open`, every part equal byte for byte, and another owner's key refused. The release archive must also match `SHA256SUMS` (archive and binary) and pass `gh attestation verify --repo starside-io/nightside`. | `@starside-io/nightside-cli` (npm), `nightside-cli` (crates.io), the Homebrew tap, the GitHub release | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, `macos-15-intel`, `windows-2022`, `windows-11-arm`. npm, cargo and release on all six; Homebrew on both macOS and on `ubuntu-24.04` (Homebrew on Linux) |
| [libraries](proofs/libraries/) | A clean project installs the four libraries with `--ignore-scripts` and nothing outside `@starside-io` lands. The drop handler runs in process behind real TLS on loopback; the libraries fetch and verify the descriptor (pinned fingerprint), seal, send, list, fetch (same bytes), open (message, sender details and file equal byte for byte), acknowledge (inbox empty after). A wrong fingerprint is refused. Cross check, both suites: sealed by the library and opened by the CLI, sealed by the CLI and opened by the library. | the four libraries, plus `@starside-io/nightside-cli` from npm for the owner key and descriptor | the same six runners, Node 22 and Node 26 |
| [browsers](proofs/browsers/) | `<nightside-form>`, served as the package's one-file script and wasm with the SRI integrity from `dist/nightside-form.json`, seals and sends in a real browser to a drop over TLS; the owner reads the message back with `@starside-io/nightside` and it equals what was typed, sender details and attached file included. The page talks only to its own origin and the drop's; no cookies, localStorage, sessionStorage, IndexedDB or Cache API entries remain; a wrong `fingerprint` attribute is refused with no POST; a tampered wasm file is refused with no POST; the drop's store never holds plaintext. | `@starside-io/nightside-form`, `@starside-io/nightside-drop`, `@starside-io/nightside`, `@starside-io/nightside-cli` | `ubuntu-24.04` with Chromium, Firefox and WebKit through Playwright |
| [onion](proofs/onion/) | Nightside 0.2: a sender whose client runs no script reaches a drop only through a real Tor v3 onion service, hands it three messages sealed on the sender's own machine (an armor block pasted as the form posts it, a binary `.nightside` file, and `nightside send --tor-proxy`), and the owner reads all three back through Tor with `nightside inbox --tor-proxy`, byte for byte. The no-script page carries no script, no inline handler, nothing loaded, no URL off its own origin, the exact H20 header fields and no cookie; the descriptor fetched through Tor matches the owner's fingerprint; `send` to the onion address without `--tor-proxy` fails and the store gains nothing; the drop listens on loopback only and its store never holds plaintext. See [the onion proof](#the-onion-proof) for what it does not show. | `@starside-io/nightside-cli`, the image `ghcr.io/starside-io/nightside-drop` (else `cargo install nightside-drop`), Ubuntu's `tor` | `ubuntu-24.04` |
| [flaky](proofs/flaky/) | Nightside 0.3: a 1 GiB file goes from `nightside send` to the drop through a fault-injecting proxy (resets, truncated answers, stalls, latency, a throughput cap, windows where every connection is refused). The sender is killed outright twice and `nightside send --resume` runs until done: the same envelope id every time, the sealed file never written again, one message on the drop, the state directory empty after. `nightside inbox` reads it back through a second proxy with the same faults, rerun until done: SHA-256 and size equal to the source. The store holds no sample of the plaintext, and peak resident memory of every sender and receiver run stays under 256 MiB. Then 64 MiB through the four npm libraries (`sealStream`, `createUpload` and `send()` again after failures; `readMessage` chunk by chunk), WebAssembly memory under 8 MiB, and cross checks library to CLI and CLI to library, all through the proxy. See [the flaky proof](#the-flaky-proof). | `@starside-io/nightside-cli`, the image `ghcr.io/starside-io/nightside-drop` (else `cargo install nightside-drop`), the four libraries | `ubuntu-24.04` |
| [reply](proofs/reply/) | Nightside 0.4: a sender who knows only `tips@example.test` sends with `nightside send --doh`, where the domain has no website, only the TXT record that `nightside descriptor --print-dns` printed (served by a local DNS over HTTPS stand-in), pointing at a drop on another origin. One TXT query and nothing else for the domain; the descriptor from the drop's origin. `nightside receipt` says held; the owner runs `inbox` and `reply`; a fresh sender folder with only the ten words and the address gets acknowledged and the reply, verified, byte for byte. One word changed gets nothing known, a second reply is refused, and neither the phrase nor its token is in anything the sender left, the owner wrote, the drop stored or the logs; no stored file holds the envelope id after the ack. Refused: a record whose `k` is another owner's, a `--fingerprint` pin that differs from the record, no `--doh`, two `v=ns1` records, no record, SERVFAIL; a key address works with no DNS at all. The same loop with the libraries (`resolve`, `seal`, `checkReceipt`, `open`, `sealReply`, `postReply`), and cross checks both ways with the CLI. See [the reply proof](#the-reply-proof). | `@starside-io/nightside-cli`, the image `ghcr.io/starside-io/nightside-drop` (else `cargo install nightside-drop`), the four libraries | `ubuntu-24.04` |

Each workflow in `.github/workflows/` runs on `workflow_dispatch` (input `version`), weekly on Monday, and on a `repository_dispatch` of type `nightside-release` whose `client_payload.version` names the version to test. In `install`, `libraries` and `browsers` the input and the weekly run default to `0.4.0`. In `onion` the `workflow_dispatch` input is required, the weekly run tests `ONION_SCHEDULED_VERSION` at the top of `onion.yml` (`0.4.0`; empty means the weekly run does nothing), and any version older than 0.2 is skipped with a notice. `flaky` works the same way with `FLAKY_SCHEDULED_VERSION` at the top of `flaky.yml` (`0.4.0`), and skips any version older than 0.3; its `workflow_dispatch` also takes an optional `seed` to replay a run's faults. `reply` works the same way with `REPLY_SCHEDULED_VERSION` at the top of `reply.yml` (`0.4.0`), and skips any version older than 0.4. The version under test is one value used everywhere; the scripts refuse anything that is not a version number. No secrets are needed: the release proof's attestation check uses the workflow's own read-only token.

## Status

Nightside 0.2.0 was published on 9 December 2026. Against the published 0.2.0, the install, libraries, browsers and onion workflows all passed on GitHub runners on 9 and 10 December 2026. The flaky workflow needs 0.3, which is not published:

| Proof | Against 0.2.0 (9 and 10 December 2026) | Earlier versions |
|---|---|---|
| install | Passed, 21 of 21 cells: npm, Cargo and the release archive on `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, `macos-15-intel`, `windows-2022` and `windows-11-arm`; Homebrew on `macos-15`, `macos-15-intel` and `ubuntu-24.04` | Passed against 0.1.0 |
| libraries | Passed, 12 of 12: the same six systems, Node 22 and Node 26 | Passed against 0.1.0 and 0.2.0-rc.1 |
| browsers | Passed, 3 of 3: Chromium, Firefox and WebKit | Passed against 0.1.0 and 0.2.0-rc.1 |
| onion | Passed, through a real Tor onion service. The drop came from `cargo install nightside-drop`, because the container image package `ghcr.io/starside-io/nightside-drop` was still private, so the image path has not been exercised | Passed against 0.2.0-rc.1 |
| flaky | Written, not run: it needs a published 0.3 version. A rehearsal with locally built binaries and libraries passed on one Apple Silicon Mac (see [the flaky proof](#rehearsal-results)); it proves nothing about published packages | |
| reply | Written, not run: it needs a published version with receipts and discovery. A rehearsal with binaries and libraries built from the 0.4 branch passed on one Apple Silicon Mac, except the key address case, which needs a port below 1024 on 127.0.0.1 (see [the reply proof](#rehearsal-results-reply)); it proves nothing about published packages | |

Nightside 0.4.0 is published (npm, crates.io and the GitHub release; the Homebrew tap still served 0.2.0 and the container image package was still private). On 12 December 2026 the proofs ran against the published 0.4.0 on one Apple Silicon Mac, not yet in CI:

| Proof | Against published 0.4.0, one Mac (12 December 2026) |
|---|---|
| install | npm (20 checks), `cargo install nightside-cli` with Rust 1.94.0 (20 checks), and the release archive for `aarch64-apple-darwin` with `SHA256SUMS` and `gh attestation verify` (28 checks): passed. Homebrew not run: the tap serves 0.2.0 |
| libraries | Passed, 43 checks, Node 26 |
| browsers | Passed, 78 checks, Chromium, Firefox and WebKit |
| flaky | Passed, 72 checks in 986 s: 1 GiB through the fault proxy (403 faults, 2 kills, 5 send attempts, 36 inbox runs, peak memory 23.7 MiB sending and 26.6 MiB receiving), the drop from `cargo install nightside-drop`, then 64 MiB with the libraries and both cross checks |
| reply | Every case passed (54 checks on the Rust path, 37 on the JavaScript path) except the key address case, which needs a port below 1024 on 127.0.0.1 and cannot bind one as an unprivileged process on macOS; it runs on the Linux runner. The drop from `cargo install nightside-drop` |
| onion | Not run: no Tor on that Mac |

Not shown by any proof:

- Tor Browser itself: see the [manual checklist](#tor-browser-checklist-by-hand).
- A real domain with real TLS on the open internet: the proofs use loopback, a throwaway CA and an onion service.
- The published container image `ghcr.io/starside-io/nightside-drop`.

## TLS on loopback

The 0.1 form takes only an `https` drop address (plain `http` only on `.onion`), and so does `getDescriptor` in `@starside-io/nightside`. The upstream contact form demo bridges that with a page-side fetch wrapper and the CLI's `--insecure-plain-http-loopback`. These proofs use real TLS instead, because it is close to how a site runs:

- `proofs/shared/tls.mjs` makes a throwaway CA and one server certificate for `127.0.0.1` and `localhost` with `node:crypto` (ECDSA P-256, valid one day). No openssl, so it works the same on every runner. The CA's private key is never written.
- The drop (`createDrop` from `@starside-io/nightside-drop`) is served over `node:https` with that certificate on `127.0.0.1` and a free port, through the handler's `handle(raw)` interface, as the package's own `dist/serve.js` does over `node:http`.
- Node trusts the CA through `NODE_EXTRA_CA_CERTS`, set on a child process, so the libraries verify the certificate for real.
- The browsers do not have the CA installed (installing a CA into three browsers' own stores is not portable). Each Playwright context uses `ignoreHTTPSErrors`: the connection is still TLS and both origins are still `https`, with real CORS between them, but the browser does not check the certificate chain. This is the one test-only setting in the browser proof.
- The CLI's HTTP client trusts only its bundled roots, so it cannot reach this drop. The proofs use the CLI for `init`, `descriptor`, `fingerprint`, `seal` and `open` (all offline) and the npm libraries for everything over the network.

The owner key comes from `nightside init`, because the JavaScript library has no key generation. The library proofs read the key file with a small decoder written from the CDDL in the `nightside-cli` README (`proofs/shared/keyfile.mjs`).

## The onion proof

The 0.2 roadmap item is "Tor Browser at its safest setting can submit through a relay it does not trust". Safest means no JavaScript. `proofs/onion/run.mjs` automates the closest thing a CI runner can do reliably, on `ubuntu-24.04`:

- **Tools.** The CLI at the version under test from npm, in its own clean folder. The drop as the published image `ghcr.io/starside-io/nightside-drop:<version>`, the artifact a self-hoster runs, started with Docker on the host's network as the runner's user; if the image cannot be pulled, `cargo install nightside-drop --version <version> --locked`, and the log says which was used. `tor` from Ubuntu's archive, installed without starting its system service.
- **Two Tor instances**, both run by the script as the runner's user, each with its own data folder under the run's temp folder and no system torrc: one hosts a v3 onion service whose port 80 forwards to the drop on `127.0.0.1`; the other is the client, with a SOCKS port on `127.0.0.1`. Every port is a free one picked at run time.
- **The owner**, in its own folder: `nightside init --dir`, the onion hostname Tor wrote, a descriptor whose only carrier is `onion=http://<hostname>/v1`, then the drop with that descriptor and `--no-script`. The drop must print the owner's fingerprint and `listening 127.0.0.1:<port>`, take connections there, and not on any other address of the machine.
- **Reachability.** `GET http://<hostname>/.well-known/nightside` through the client Tor, polled for up to 5 minutes after both Tor instances report 100% bootstrapped. If it never answers, the run fails saying so, and the workflow keeps the Tor and drop logs as the `onion-logs` artifact.
- **The sender**, in its own folder, with curl (a client that runs no script, given `--socks5-hostname` so Tor resolves the name), three messages each with its own random text:
  - Paste: `GET /v1/paste` through Tor is 200 with exactly the H20 header fields (`Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store`, `Content-Type: text/html; charset=utf-8`, `Access-Control-Allow-Origin: *`) and no `Set-Cookie`; no `<script`, no `on...=` handler, no style, image, frame, link, base or meta refresh, no `src`, and no URL that is not path-absolute on its own origin; two forms posting `multipart/form-data` to `/v1/paste` and `/v1/file`, `armor` and `file` the only named controls, the owner fingerprint, and the descriptor as a same-origin download; the same bytes on a second request. The descriptor downloaded through Tor equals the owner's file and its fingerprint the one the owner printed. `nightside seal --armor` runs offline, and the block, with CR LF line breaks as a browser sends a textarea, is posted as one `armor` part: 200, a script-free page with the same header fields, and one more message in the store.
  - File: a binary envelope from `nightside seal`, posted as one `file` part to `/v1/file`: 200, the same success page byte for byte, one more message in the store.
  - CLI: `nightside send --to http://<hostname>/v1` without `--tor-proxy` exits 1, names `--tor-proxy`, prints no id, and the store gains nothing; with `--tor-proxy socks5h://127.0.0.1:<port>` it prints an envelope id and the store gains one message.
- **The store** holds three messages and no file in it contains any of the three plaintexts or their random part. Every file in it is private to the drop's user.
- **The owner** runs `nightside inbox --tor-proxy` through the client Tor: three messages, one of them the id `send` printed, each plaintext equal byte for byte; after the acknowledgement the store holds no message and `inbox --list` is empty.

Every request of the sender and the owner goes through the client Tor's SOCKS port: for curl by construction (`--socks5-hostname`, no other proxy, no curlrc), and for the CLI because the descriptor lists no address but the onion one, and the CLI fails closed without `--tor-proxy` (checked above). A runner cannot block direct egress, so this is shown by the CLI's behaviour, not by a firewall.

**What it does not show.** It does not drive Tor Browser. Tor Browser is not reliably automatable in CI, and the proof does not try. curl stands in for a browser with scripts off: it sends what a plain HTML form sends, but it is not Tor Browser's form handling, its Safest level, or its rendering of the page. To sign off the roadmap item, a person runs the checklist below.

### Tor Browser checklist (by hand)

With a drop for a published 0.2 version running behind an onion service with `--no-script` (for example the `compose.yaml` of the Nightside repository's `deploy/docker/`), and the owner's fingerprint at hand:

1. In Tor Browser, set the Security Level (the shield icon, or Settings, Privacy and Security) to **Safest**. Restart Tor Browser if it asks.
2. Open `http://<hostname>.onion/v1/paste`. The page shows the owner fingerprint; compare it with the one the owner gave you.
3. Click "Download the signed descriptor". It saves `nightside-descriptor.cbor`.
4. On your own computer, with the 0.2 CLI: `nightside seal --to nightside-descriptor.cbor --fingerprint <fingerprint> --message note.txt --armor --out message.txt`.
5. Paste all of `message.txt` into the textarea and send it. The page says the sealed message was stored and shows no id.
6. Back on the page, upload a binary `.nightside` file (the same `seal` command without `--armor`, `--out message.nightside`) with the file form. The same success page.
7. The owner runs `nightside inbox --at http://<hostname>.onion/v1 --tor-proxy socks5h://127.0.0.1:<port> --out-dir messages` and reads both messages, equal to what you sealed.
8. Write down the Tor Browser version, the security level shown, the Nightside version, and the result of each step.

### The developer switch: a rehearsal, not a proof

`NIGHTSIDE_PROOFS_DEV_BIN_DIR=<folder>` makes `proofs/onion/run.mjs` use `<folder>/nightside` and `<folder>/nightside-drop` (for example a local `cargo build --release`) instead of installing published packages. `--without-tor` runs every step that needs no Tor against the drop on loopback: the page checks, paste, file, the fail-closed `send` to an onion address, and `send` and `inbox` over the CLI's test-only `--insecure-plain-http-loopback` (the descriptor then lists an extra `http=https://127.0.0.1:<port>/v1` so the CLI can reach the drop at all; the onion name is a well-formed v3 name that nothing serves). A run with either switch prints `REHEARSAL` and proves nothing about the published packages; with `--without-tor`, nothing about Tor either. No workflow sets them.

## The flaky proof

The 0.3 roadmap item is "a 1 GB tip over a flaky connection". `proofs/flaky/run.mjs` sends a 1 GiB file through a connection that keeps failing, reads it back through one just as bad, and checks that it arrives byte for byte, with bounded memory on both sides and no plaintext on the drop.

### The fault model

`proofs/shared/fault-proxy.mjs` is a TCP proxy in plain Node on 127.0.0.1, between the client and the drop. It runs as a child process. For each connection it draws, from a generator seeded with the run's seed, the proxy's label and the connection's number:

| Fault | Rate or value | What the client sees |
|---|---|---|
| Reset | 10% of connections | At a random byte offset of the request or of the answer nothing more is forwarded, and 100 ms later both sides are reset (RST). The pause lets bytes already written reach the client first: reset at once, a macOS client sometimes dropped the RST and hung until its own 120 s timeout |
| Truncated answer | 4% of connections | The answer stops at a random byte offset with a clean close |
| Stall | 1% of connections | From a random offset nothing moves either way. A stalled request is dropped by the drop's own 10 s read timeout; the proxy resets the client side after 15 s |
| Latency | 5 to 40 ms | One-way delay before the first byte, each direction |
| Throughput cap | 6 MiB/s | Each direction of each connection |
| Refused windows | one every 10 to 50 s after the previous; 80% last 1 to 3 s, 20% last 20 to 30 s | Every new connection is closed the moment it is accepted, before a byte moves; connections already open go on. A 20 to 30 s window outlasts the CLI's retries of one request (0.25 s doubling over six tries, about 16 s), so the CLI gives up and the proof runs it again. Two truer forms of refusal were tried first and dropped: closing the listener, and a reset on accept. On macOS both left some client connections half-open, so the client waited out its own 120 s timeout, which tested the proxy rather than Nightside. |

Offsets come from the HTTP head the proxy sees (`Content-Length`), so a planned fault always lands inside the request or answer. A TLS stream (the libraries) shows no head, and its offset is drawn over the first 1 MiB plus 4 KiB. A 1 GiB message is 1,024 chunk requests each way, so with resends each direction sees about 1,200 connections and about 180 connection faults, plus the refused windows (the rehearsal below injected 197 on the send side and 206 on the read side). The cap moves a 1 MiB chunk in about 0.17 s, far inside the drop's 60 s deadline for a whole request (it needs about 18 KB/s): only an injected stall can hold a chunk request up, and the drop or the proxy then ends it within 15 s.

**The seed.** Each run prints `seed: N`. `--seed N` (or `FLAKY_SEED`, or the workflow's `seed` input) replays it: the same fault for the k-th connection of each proxy, and the same refused windows, the same points at which the sender is killed, and the same file. Which request becomes the k-th connection depends on timing (four uploads run in parallel), so the plan replays exactly and the interleaving only nearly. Each proxy writes every fault it injected (time, connection, kind, direction, offset, request line) to `logs/<label>.json`.

### What it checks

Rust path, 1 GiB, with the CLI from npm and the drop as the published image (else `cargo install nightside-drop`; the log says which):

- The owner makes a key and a descriptor whose only address is the proxy and whose `limits.message` (the compact envelope length, spec/carriers/http.md H23) takes the file: 1.13 times its size plus 4 MiB, since Padme adds at most 12%. The drop runs on loopback with a quota of three times the size, its store on the runner's disk.
- The file is generated from the seed as an AES-256-CTR keystream, never held in memory. Its SHA-256 and 24 sample windows of 64 bytes are recorded.
- `nightside send` through the proxy, killed outright (SIGKILL) at a random point of the upload, then `nightside send --resume`, killed again, then resumed until done (at most 100 attempts and 20 minutes). A run that gives up after its own retries counts as an attempt. Before each resume: `send --pending` lists exactly the one id, and the sealed file in the state directory has the same inode, size and modification time as when it was sealed. No resume prints sealing progress, so nothing is sealed again. Every run names the same id, and the last prints it. The drop then holds exactly one message and the sender's state directory is empty.
- No file in the drop's store contains any sample window or the message text.
- `nightside inbox` through a second proxy instance with the same fault model, rerun until done (at most 100 attempts and 20 minutes). The received file has the source's size and SHA-256, and the text part is equal byte for byte. No `.partial` folder is left, the drop holds no message after the acknowledgement, and `inbox --list` is empty.
- Peak resident memory of every sender and receiver run, from `/usr/bin/time` (`-v` on Linux, `-l` on macOS), is under 256 MiB. The CLI is built to stay at a few chunks of 1 MiB.
- Each large copy is deleted as soon as it is not needed: the source once it is sealed, the received file once it is hashed, the store at the end. The run fails early if the disk has less than three times the size plus 512 MiB free.

JavaScript path, 64 MiB, the four libraries from the registry in a clean project:

- The JS drop (`createDrop` over `fileStore`) runs in process behind the same proxy. It answers on one port, over TLS for the libraries and plain HTTP for the CLI's test-only `--insecure-plain-http-loopback`. Every answer closes its connection, as the Rust drop's do, and the host counts each request line to tell which were sent again.
- `sealStream` over a seeded sized stream, then `createUpload`. `send()` is called again after each failure, at most 40 times. One failure is forced with an abort at a seeded point; the others are the proxy's (the library's own retries are set to 2, so faults reach the caller). The same id throughout, and exactly one message listed.
- The store holds no sample window. `readMessage` through a second proxy reads each part chunk by chunk, starting over after a failure: SHA-256 and size equal the source's.
- The WebAssembly memory of the sender and owner modules stays under 8 MiB, the bound in the library's README.
- Cross checks through the proxy: 16 MiB uploaded with the library and read with `nightside inbox`, and 16 MiB sent with `nightside send` (resumed until done) and read with `readMessage`.

### What it does not show

- It shows loopback with injected faults, not a real bad network: no packet loss or reordering below TCP, no changing addresses, no NAT timeouts, no mobile radio.
- Not Tor (the onion proof covers Tor, with small messages).
- Not a browser tab: the libraries run in Node, so `<nightside-form>` uploading in a page is not covered.
- Not the published container image until it can be pulled (the onion proof's note applies).

### A real poor connection (by hand)

1. On one machine, run a drop with uploads on (its descriptor's `limits.message` above the file size), behind TLS or an onion service you can reach from the internet.
2. On another machine, make the connection poor: a phone hotspot with weak signal, or a traffic shaper (on macOS the Network Link Conditioner, from Apple's Additional Tools for Xcode, with a profile such as "Very Bad Network"; on Linux `tc qdisc add dev IFACE root netem loss 5% delay 200ms`).
3. `nightside send --to ADDR --fingerprint FP --file a-1-GiB-file`. Pull the network partway through, or close the laptop lid, then run `nightside send --resume ID` until it prints the id. Check that `nightside send --pending` lists nothing.
4. The owner runs `nightside inbox` on a poor connection too, again until done, and compares `sha256sum` of `part-2` with the source.
5. Write down the connection used, the shaper settings, the Nightside version, how many resumes each side needed, and the result.

### Time and disk on CI

Expected about 20 minutes on `ubuntu-24.04`, most of it the sequential read of 1 GiB through the faults; the job allows 30, and each rerun phase is bounded at 100 attempts and 20 minutes. A standard GitHub-hosted Linux runner has 14 GB of SSD storage (GitHub Docs, "GitHub-hosted runners", the table of standard runners, for public and private repositories alike). At its peak the Rust path holds three copies of the file (the sealed file and the store during the upload, then the store, the received file and the inbox's cache of sealed chunks while reading), about 3.5 GiB with the margin, and the JavaScript path a few hundred MiB more. The workflow prints `df -h` before the run, and the script checks free space before each path.

### Rehearsal results

On one Apple Silicon Mac (macOS, Node 26), 10 December 2026, with the developer switches below, so these runs prove nothing about published packages:

- **Rust path, 1 GiB, seed 1349701909.** The binaries were built from `phase-14-build-0.3` of the Nightside repository at commit `f2f5e08` (exported with `git archive` and built under this repository's `tmp/`; they print `0.2.0`, as that branch's version was not bumped). Passed in 863 s.
  - Send: 5 attempts in 171 s. The first `send` sealed once (envelope id unchanged afterwards) and gave up in a 25 s refused window, a resume gave up the same way, two resumes were killed at 40% and 70%, and the fifth finished. 197 faults on 1,229 connections: 134 resets, 47 truncated answers, 12 stalls, 4 refused windows (31 s, 37 connections refused). 198 chunk PUTs sent again.
  - Read: 37 `inbox` runs in 676 s, most of them failing at once inside refused windows. 206 faults on 1,239 connections: 127 resets, 54 truncated answers, 9 stalls, 16 refused windows (159 s, 82 connections refused). 186 chunk GETs sent again. SHA-256 and size equal to the source.
  - Peak resident memory: sender 26.0 MiB, receiver 27.5 MiB. The store (1,028 files, 1 GiB) held none of the 24 sample windows.
  - A clean connection took 227 ms at the median (a chunk at the 6 MiB/s cap plus latency).
  - The same seed gave the same send-side fault counts on every run.
- **Rust path, 64 MiB**, with binaries from the same branch: passed several times while the script was written (about 6 to 7 s to send with 2 kills, 20 s to 110 s to read).
- **JavaScript path, 64 MiB.** Passed against the libraries' `dist` folders built from `phase-14-build-0.3`, before the proxy fixes below. After the fixes it was run again against the `dist` folders then in the checkout, which had been rebuilt from 0.4 work in progress, so that run checks the script, not 0.3. It passed in 59 s: 2 `send()` calls (one forced abort), 2 `readMessage` calls, WebAssembly memory 3.3 MiB for the sender and 4.4 MiB for the owner, and both cross checks.
- Not rehearsed: the published CLI, image, crate and libraries, the container image path (no published 0.3 image), Linux and GNU time, and GitHub's runners.

While the rehearsal was written, the proxy itself was found to cause half-open connections on macOS three ways (closing the listener for a refused window, a reset on accept, and a reset right after writing), each costing the CLI its 120 s per-call timeout. The fault model above is the one that does not. These were faults of the test harness, not of Nightside.

## The reply proof

The 0.4 roadmap item is "send to `tips@domain` with no website, and get an answer back". `proofs/reply/run.mjs` runs the whole loop against a local stand-in for DNS: no real domain, no real resolver, and no request leaves 127.0.0.1.

### The DNS stand-in

`proofs/shared/doh.mjs` is an authoritative answerer for one zone, `example.test` (a reserved name, RFC 2606), behind a DNS over HTTPS front (RFC 8484: `POST /dns-query` with `application/dns-message`, or `GET ?dns=`), in plain Node, on 127.0.0.1. It forwards nothing. It holds TXT records given as character-strings and answers NXDOMAIN for every name it does not hold (NODATA for a name with records only below it, such as `example.test` itself), or SERVFAIL for everything when told to. One port takes TLS with the run's throwaway CA and plain HTTP, told apart by the first byte. Every request is logged: transport, method, content type, the question, the DNSSEC OK bit, the message id, and the rcode and number of answers. The record it serves is the line `nightside descriptor --print-dns` printed, with `LOCAL` and `DOMAIN` filled in as the CLI's README says, so the printed record is part of what is proven.

**The one test-only setting.** The CLI trusts only its bundled roots and has no option to trust another CA, so it reaches the stand-in and the drop through its documented switch `--insecure-plain-http-loopback`: plain HTTP to a loopback host (127.0.0.0/8, `[::1]`, `localhost`) and nothing else. Nothing else is weakened. The libraries use TLS with the run's CA (`NODE_EXTRA_CA_CERTS`).

**No website.** Nothing answers for `example.test`: the zone has no A or AAAA record and no server listens for it. The drop runs on 127.0.0.1 on a port of its own, a different origin from the stand-in. (`d=https://localhost:PORT/v1` would have been a different host name too, but `--print-dns` refuses a single-label host, so the drop is at `127.0.0.1`.)

### What it checks

Rust path, with the CLI from npm and the drop as the published image (else `cargo install nightside-drop`; the log says which), the drop run with `--log`:

- `descriptor --print-dns` prints a TXT line for `LOCAL._nightside.DOMAIN.` with a TTL of 3,600, whose text is exactly `v=ns1; k=<fingerprint>; d=<the drop's address>`.
- `send --to tips@example.test --doh <stand-in>` with a random message and file. Exit 0, an envelope id on standard output, and ten words on standard error. The words are kept by the script, never printed (every printed line is masked) and never written. The stand-in got exactly one request: `POST`, `application/dns-message`, TXT `tips._nightside.example.test`, message id 0, DNSSEC OK set, and no query for `example.test` or any other name. The drop's log shows the descriptor served and the message taken, and the CLI says it checked the fingerprint against the record's `k`.
- No file in the sender's folder holds the phrase, any two neighbouring words of it, or the receipt token in bytes or in text form. The token is derived as spec/sealing.md S17 says, and the derivation is checked against the spec's own example first.
- `receipt` with the words on standard input: `status: held`, `reply: none`.
- The owner runs `inbox` (message and file byte for byte, `reply-to` written), then `reply` with a random answer and file. Nothing the owner's runs wrote holds the phrase or its token.
- A fresh folder with nothing but the words and the address: `receipt --out-dir` says `status: acknowledged` and writes the reply's text and file, byte for byte. The CLI writes nothing of a reply whose owner signature does not verify.
- The phrase with one word changed (to another listed word) gets `status: nothing known`. A second, different reply is refused.
- The drop's store, after the ack and the reply: no file name or content holds the phrase, its token, or the envelope id (raw, hex or text). The message and index files are gone, and only the receipt and reply files remain, named by the receipt id. The run's logs, which a failed CI run keeps, hold no trace of the phrase either.
- Trust and failure cases, each a separate `send` against the same rig, judged by the stand-in's log and the drop's log:

| Case | Expected, and checked |
|---|---|
| The record's `k` is another owner's | Refused after fetching the descriptor; both fingerprints shown; the drop receives no message |
| `--fingerprint` differs from the record | Refused before the drop is contacted; both fingerprints shown |
| No `--doh` | Refused before any request: the stand-in's log stays empty, the drop is not contacted |
| Two `v=ns1` records | Refused after the one query; the drop is not contacted |
| No record (NXDOMAIN) | Refused; the drop is not contacted |
| SERVFAIL | The answer is not used; the drop is not contacted |
| Key address `ns1:<fingerprint>@127.0.0.1` | Sent, with no DNS at all: the stand-in is asked nothing. A key address has no port, so the descriptor comes from the default port. Under the CLI's test switch, which rewrites `https://` to `http://` for a loopback host, that is port 80 (plain HTTP), not 443: a second drop with the same descriptor listens on 127.0.0.1:80. The workflow lets the runner's user bind it (`net.ipv4.ip_unprivileged_port_start=80`, on a runner that is thrown away after) |

JavaScript path, the four libraries from the registry in a clean project, with their own stand-in and the JS drop (`createDrop` over `fileStore`) in process, on one port for TLS and plain HTTP:

- `resolve("tips@example.test", { doh })` verifies the descriptor against the record's `k`, with one TXT query over TLS.
- `seal` draws a receipt for the `tip` profile, and the phrase does not show through `String()` or JSON. `send`, then `checkReceipt` says held.
- The owner, with the library: `inbox`, `fetchMessage`, `open` (`canReply`, `replyTarget`, the message and file byte for byte), `sealReply`, `postReply`, `ack`. `checkReceipt` then says acknowledged, with the reply verified and equal byte for byte.
- Cross checks: sent by the library, answered by `nightside inbox` and `nightside reply`, read by `checkReceipt`; sent by `nightside send`, answered by the library, read by `nightside receipt`.
- The JS drop's store holds none of the three phrases or their tokens.

### What it does not show

- It shows the whole loop against a local stand-in for DNS. It does not show a real domain, a real public resolver, or DNSSEC validation: the stand-in sets no AD bit, and SERVFAIL stands in for a bogus answer.
- Not a browser: `<nightside-form>` with a key or name address and its receipt checker are not covered.
- Not Tor. A Tor variant (the name lookup and the drop through `--tor-proxy`) is left out: the lookup would need a DoH server reachable through Tor, either a second onion service in the onion proof's rig or a public resolver through an exit, which breaks the no-network rule. It was not tried, Tor could not be rehearsed on the machine this was written on, and it would add Tor's bootstrap to every run. It is in the checklist below instead.
- Not the published container image until it can be pulled.

### Doing it for real (by hand)

1. On the owner's machine: `nightside init`, `nightside descriptor --out descriptor.cbor --carrier http=https://DROP-HOST/v1 ... --profile tip --accept tip/v1`, and run a drop with that descriptor on a host you control (not on the domain of the address).
2. `nightside descriptor --print-dns descriptor.cbor`. Publish the printed line at your DNS provider as `tips._nightside.YOUR-DOMAIN`, for a domain that has no website: no A or AAAA record at all. Check it with `dig TXT tips._nightside.YOUR-DOMAIN`.
3. On another machine, with a public DNS over HTTPS resolver of your choice: `nightside send --to tips@YOUR-DOMAIN --doh https://RESOLVER/dns-query --message note.txt`. Write down the ten words.
4. Owner: `nightside inbox --at tips@YOUR-DOMAIN --doh ...`, then `nightside reply --at tips@YOUR-DOMAIN --doh ... --to-message DIR --message answer.txt`.
5. Sender, later: `nightside receipt --at tips@YOUR-DOMAIN --doh ...`, typing the words. Expect `status: acknowledged` and the answer.
6. Look at the logs. The resolver's, if it offers one, should show one TXT query per command for `tips._nightside.YOUR-DOMAIN`, and nothing for the domain itself. The drop's (`--log`) should show `descriptor`, `messages`, `inbox`, `ack`, `replies` and `receipts`, with no address, path or token in any line. Note whether the CLI reported the answer validated with DNSSEC (it says so when the resolver sets AD).
7. With Tor: the same with `--tor-proxy socks5h://127.0.0.1:PORT` and a DoH resolver reachable as an onion service or through an exit, and the drop's `o` address in the record. Check that the run says the lookup went through Tor.
8. Write down the domain's DNS provider, the resolver, the Nightside version and the result of each step.

### Rehearsal results (reply)

On one Apple Silicon Mac, 10 December 2026, with the developer switches, so it proves nothing about published packages. The binaries were built from `phase-16-build-0.4` of the Nightside repository at commit `aa85896` (exported with `git archive` and built under this repository's `tmp/`; they print `0.2.0`, as that branch's version was not bumped). The libraries were the checkout's `dist` folders, built from the same sources (no file under `packages/` or `crates/` differs from `aa85896`), copied and packed under `tmp/`.

- Rust path: passed. The loop, every check above, and six of the seven failure cases. In 8 s with the JavaScript path, 78 checks in all.
- The key address case was not rehearsed: macOS does not let an unprivileged process bind a port below 1024 on 127.0.0.1, and binding every interface is not done here. It runs on the Linux runner.
- JavaScript path: passed, the loop and both cross checks.
- Not rehearsed: the published CLI, image and libraries, Linux, and GitHub's runners.

## Running locally

Node 22 or newer, npm, and for each channel the tool it needs. Every run writes only to a new folder under `tmp/` (git-ignored), or under `PROOF_TMP` if set. Set `NIGHTSIDE_VERSION` or pass `--version` to test another version. Local servers bind to `127.0.0.1` on a free port and are stopped by the script that started them.

npm commands in the scripts run with `NPM_CONFIG_USERCONFIG` pointed at the null device, so no user `.npmrc` is read. Do the same for any npm command you type by hand below.

### install

```
# the nightside on your PATH, however it was installed
node proofs/install/roundtrip.mjs

# a specific binary, for example an npm global install into a temp prefix
NPM_CONFIG_USERCONFIG=/dev/null npm install -g --prefix "$PWD/tmp/npm-prefix" @starside-io/nightside-cli@0.4.0
node proofs/install/roundtrip.mjs --bin "$PWD/tmp/npm-prefix/bin/nightside" --channel npm

# cargo into a temp root
cargo +1.94.0 install nightside-cli --version 0.4.0 --locked --root "$PWD/tmp/cargo-root"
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

### onion

Needs a published 0.2 version, `tor` on PATH (or `--tor PATH`) and curl. On Linux with Docker the drop is the published image; elsewhere it is `cargo install nightside-drop` (Rust 1.94 or newer). Do not point it at a system Tor: the script starts its own two.

```
node proofs/onion/run.mjs --version 0.4.0

# rehearsal only: local binaries, no Tor (proves nothing about published packages)
NIGHTSIDE_PROOFS_DEV_BIN_DIR=/path/to/nightside/target/release node proofs/onion/run.mjs --version 0.4.0 --without-tor
```

### flaky

Needs a published 0.3 version, `/usr/bin/time` (Linux or macOS) and about 4 GiB free under `tmp/` (or `PROOF_TMP`). On Linux with Docker the drop is the published image; elsewhere `cargo install nightside-drop`. `--size-mib` changes the size of the Rust path (default 1024), `--js-size-mib` and `--cross-size-mib` those of the JavaScript path (64 and 16), `--paths rust` or `--paths js` runs one path, and `--seed N` replays a run.

```
node proofs/flaky/run.mjs --version 0.4.0
node proofs/flaky/run.mjs --version 0.4.0 --seed 1234 --size-mib 64

# rehearsal only: local binaries and built packages (proves nothing about published packages)
NIGHTSIDE_PROOFS_DEV_BIN_DIR=/path/to/nightside/target/release \
NIGHTSIDE_PROOFS_DEV_JS_DIR=/path/to/nightside/packages \
  node proofs/flaky/run.mjs --size-mib 64
```

`NIGHTSIDE_PROOFS_DEV_JS_DIR` names a Nightside checkout's `packages/` folder whose `dist` folders are built. The script copies each library's `package.json`, `dist` and licences into the run's folder, points `workspace:*` dependencies at the sibling tarball, packs them there with `npm pack --ignore-scripts`, and installs the tarballs. Nothing is written into the checkout. Like `NIGHTSIDE_PROOFS_DEV_BIN_DIR`, it makes the run a rehearsal that proves nothing about published packages, and no workflow sets it.

### reply

Needs a published version with receipts and discovery. The key address case needs this user to be able to bind 127.0.0.1:80 (on Linux, `sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80`); a rehearsal skips it and says so. Nothing leaves 127.0.0.1: the DNS stand-in answers only for `example.test`.

```
node proofs/reply/run.mjs --version 0.4.0
node proofs/reply/run.mjs --version 0.4.0 --paths rust

# rehearsal only (proves nothing about published packages)
NIGHTSIDE_PROOFS_DEV_BIN_DIR=/path/to/nightside/target/release \
NIGHTSIDE_PROOFS_DEV_JS_DIR=/path/to/nightside/packages \
  node proofs/reply/run.mjs
```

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
               the CLI wrapper, the key file reader, TLS certificates, HTTPS hosts,
               ports, background processes and the drop (services.mjs), the
               fault-injecting proxy (fault-proxy.mjs), the DNS over HTTPS
               stand-in (doh.mjs)
  install/     roundtrip.mjs, release-archive.mjs
  libraries/   run.mjs (install, then scenario.mjs in a child node)
  browsers/    run.mjs (install, then scenario.mjs in a child node)
  onion/       run.mjs, services.mjs (Tor), nojs.mjs (curl, page checks)
  reply/       run.mjs (the Rust path and the failure cases), js-scenario.mjs (the
               JavaScript path, in a child node), phrase.mjs (the receipt phrase:
               derivation, masking, search)
  flaky/       run.mjs (the Rust path), js-scenario.mjs (the JavaScript path, in a
               child node), data.mjs (seeded source, store search), measure.mjs
               (peak memory with /usr/bin/time)
.github/workflows/
  install.yml, libraries.yml, browsers.yml, onion.yml, flaky.yml, reply.yml
```

## License

Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).

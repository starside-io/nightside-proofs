// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender's browser with scripts off, played by curl: a client that runs
// no script at all. Through Tor it is given `--socks5-hostname`, so the
// onion name goes to Tor as a name and is never resolved here. It follows
// no redirect, reads no curlrc (-q) and keeps no cookies.

import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { check, fail, run } from "../shared/util.mjs";

let counter = 0;

/**
 * One request. `socksPort` sends it through the Tor client's SOCKS port;
 * without it (the rehearsal) curl is told to use no proxy at all.
 * `form` is { name, file, kind: "text" | "file" }: one multipart part, as a
 * form with one named control sends it.
 */
export function curl({ url, socksPort, method = "GET", form, dir, timeoutSec = 300 }) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  counter += 1;
  const headersFile = join(dir, `response-${counter}.headers`);
  const bodyFile = join(dir, `response-${counter}.body`);
  const args = [
    "-q",
    "--silent",
    "--show-error",
    "--connect-timeout",
    "120",
    "--max-time",
    String(timeoutSec),
    "--dump-header",
    headersFile,
    "--output",
    bodyFile,
    "--write-out",
    "%{http_code}",
  ];
  if (socksPort !== undefined) {
    args.push("--socks5-hostname", `127.0.0.1:${socksPort}`);
  } else {
    args.push("--noproxy", "*");
  }
  if (method === "HEAD") {
    args.push("--head");
  } else if (method !== "GET") {
    args.push("--request", method);
  }
  if (form !== undefined) {
    if (/[;,"\\]/.test(form.file)) {
      fail(`path not usable in a curl form field: ${form.file}`);
    }
    args.push(
      "--form",
      form.kind === "text"
        ? `${form.name}=<${form.file}`
        : `${form.name}=@${form.file};type=application/octet-stream;filename=message.nightside`,
    );
  }
  args.push(url);
  const env = { ...process.env };
  for (const name of ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "no_proxy", "NO_PROXY"]) {
    delete env[name];
  }
  const started = Date.now();
  const result = run("curl", args, { stdio: ["ignore", "pipe", "pipe"], env });
  if (result.status !== 0) {
    fail(`curl ${method} ${url} exited with ${result.status}: ${result.stderr.toString().trim()}`);
  }
  const raw = readFileSync(headersFile, "latin1");
  const blocks = raw.split(/\r\n\r\n/).filter((b) => b.trim() !== "");
  const lines = (blocks.at(-1) ?? "").split("\r\n").slice(1);
  const headers = lines.map((line) => {
    const at = line.indexOf(":");
    return [line.slice(0, at).trim().toLowerCase(), line.slice(at + 1).trim()];
  });
  return {
    status: Number(result.stdout.toString()),
    headers,
    header: (name) => headers.filter(([n]) => n === name).map(([, v]) => v),
    body: readFileSync(bodyFile),
    ms: Date.now() - started,
  };
}

/** The exact header fields of spec/carriers/http.md H20, on every H19 and H20 page. */
export const PAGE_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "cross-origin-opener-policy": "same-origin",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
};

/** Header fields and markup every no-script page must have, whatever it says. */
export function checkScriptFreePage(response, label) {
  for (const [name, value] of Object.entries(PAGE_HEADERS)) {
    const got = response.header(name);
    check(
      got.length === 1 && got[0] === value,
      `${label}: ${name}: ${value} (got ${JSON.stringify(got)})`,
    );
  }
  check(response.header("set-cookie").length === 0, `${label}: no Set-Cookie`);
  check(response.header("date").length === 1, `${label}: a Date field`);
  const html = response.body.toString("utf8");
  check(/^<!doctype html>/i.test(html), `${label}: a complete HTML document`);
  const lower = html.toLowerCase();
  const forbidden = [
    "<script",
    "<style",
    "<link",
    "<img",
    "<picture",
    "<svg",
    "<iframe",
    "<frame",
    "<object",
    "<embed",
    "<video",
    "<audio",
    "<source",
    "<base",
    "http-equiv",
    "javascript:",
  ];
  for (const tag of forbidden) {
    check(!lower.includes(tag), `${label}: no ${tag}`);
  }
  check(!/\son[a-z]+\s*=/i.test(html), `${label}: no inline event handler attribute (on...=)`);
  check(!/\s(style|src|srcset|background|poster|formaction)\s*=/i.test(html), `${label}: no style, src, srcset, background, poster or formaction attribute`);
  check(!/[a-z][a-z0-9+.-]*:\/\//i.test(html) && !/["']\/\//.test(html), `${label}: no absolute or scheme-relative URL anywhere`);
  const urls = [...html.matchAll(/\s(?:href|action)\s*=\s*"([^"]*)"/gi)].map((m) => m[1]);
  check(
    urls.every((u) => /^\/[^/]/.test(u)),
    `${label}: every href and action is path-absolute on the page's own origin (${urls.join(", ") || "none"})`,
  );
  return html;
}

/** What only the no-script page of H20 must contain, for an address with path `p`. */
export function checkPasteForm(html, { p, fingerprint }) {
  const forms = [...html.matchAll(/<form\b([^>]*)>/gi)].map((m) => m[1]);
  check(forms.length === 2, `the page has exactly two forms (${forms.length})`);
  const want = [`${p}/paste`, `${p}/file`];
  for (const [i, attrs] of forms.entries()) {
    check(
      new RegExp(`\\smethod="post"`, "i").test(attrs) &&
        new RegExp(`\\saction="${want[i]}"`).test(attrs) &&
        /\senctype="multipart\/form-data"/i.test(attrs),
      `form ${i + 1} posts multipart/form-data to ${want[i]}`,
    );
  }
  check(/<textarea\b[^>]*\sname="armor"[^>]*>/i.test(html), 'a <textarea name="armor">');
  const fileInput = /<input\b([^>]*\stype="file"[^>]*)>/i.exec(html);
  check(fileInput !== null && /\sname="file"/.test(fileInput[1]), 'an <input type="file" name="file">');
  check(!/\smultiple\b/i.test(fileInput[1]), "the file input takes one file (no multiple)");
  const names = [...html.matchAll(/\sname\s*=\s*"([^"]*)"/gi)].map((m) => m[1]).sort();
  check(
    JSON.stringify(names) === JSON.stringify(["armor", "file"]),
    `the only named controls are armor and file (${names.join(", ")}), so a submit sends exactly one part`,
  );
  check(html.includes(fingerprint), "the page shows the owner fingerprint");
  check(
    html.includes('<a href="/.well-known/nightside" download="nightside-descriptor.cbor">'),
    "the page links the signed descriptor as a same-origin download",
  );
}

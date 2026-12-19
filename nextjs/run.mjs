// `npm run verify`: builds the app, starts it, opens /?verify=1&demo=1 in headless Chrome and
// prints what the page prints: one line per check, then `POLYJOSE-VERIFY: P/R PASS`; then the
// demo walk's information line, any step that didn't give its expected outcome, and
// `POLYJOSE-PLAYGROUND: N/M OK`. Exits 0 only when P = R = EXPECTED_CHECKS,
// N = M = EXPECTED_WALK_STEPS, both result lines agree with the lines above them, and the
// secrets scan over the browser console and the server output finds nothing.
//
// The secrets scan (PLAYGROUND.md, "Secrets") reads every log entry, with its continuation parts
// joined back, and looks for
// - a private or symmetric JWK member as JSON (`"d":`, `"k":`, `"priv":`, …) or an unhandled
//   PolyjoseError;
// - the `d` of the server's two keys: this script generates them and gives them to `next start`
//   as POLYJOSE_SERVER_JWKS, so the server runs on configured keys;
// - the private values (`d`, `p`, `q`, `dp`, `dq`, `qi`) of the RSA test key in
//   lib/browser/test-keys.ts.
// The values of the keys the page makes, the `priv` of its ML-DSA keys included, are the demo
// walk's last step (lib/browser/demo.ts): only the page knows them, and the server has no ML-DSA
// key. Only counts are printed, never a line or a value.
//
// Needs Node.js 22.12 or later, the installed packages (`npm ci --ignore-scripts`), and Google
// Chrome or Chromium.
//
// Environment:
//   CHROME        the Chrome binary (default: the macOS Google Chrome app, else google-chrome,
//                 google-chrome-stable, chromium or chromium-browser on PATH)
//   RUN_TIMEOUT   seconds from starting the server to the page's last result line (default
//                 120). When it runs out, `POLYJOSE-VERIFY: 0/<N> PASS (timeout)` and
//                 `POLYJOSE-PLAYGROUND: 0/<M> OK (timeout)` are printed and the exit is 1
//
// The server listens on a free port of 127.0.0.1. Chrome runs with a fresh profile in a
// `.verify-*` folder here, removed afterwards. Only the processes this script started are
// stopped.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, constants, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import path from "node:path";
import process from "node:process";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { jwkGenerateEc } from "@polyjose/node";

/** The number of `nextjs/*` checks the page runs (lib/browser/checks.ts). */
const EXPECTED_CHECKS = 9;

/**
 * The number of demo walk steps (lib/browser/demo.ts), enabled cells and actions only:
 * - 18 JWS algorithms (ML-DSA-44, -65 and -87 among them) × JWS and JWT (36), and × 4 failure
 *   actions, less wrong key and other algorithm for the 6 RSA rows and other algorithm for
 *   EdDSA and Ed25519 (72 − 14 = 58);
 * - 27 JWE key-management cells (16 of them ECDH-ES on 4 curves) × 6 `enc` (162), and × 3
 *   failure actions, less wrong key and other `alg` for RSA-OAEP-256 (81 − 2 = 79);
 * - Verify and Decrypt again (2), the Keys tab (3: ES256, ML-DSA-65, HS256), the Server tab (9),
 *   and the secrets check over the walk's own log (1).
 */
const EXPECTED_WALK_STEPS = 350;

/**
 * A private or symmetric JWK member as JSON (`"d":`; `"priv":`, an AKP key's seed, RFC 9964 §4),
 * or an unhandled polyjose error.
 */
const SECRETS = /"(d|p|q|dp|dq|qi|oth|k|priv)"\s*:|PolyjoseError/;

/** The private members of the RSA test key whose values the scan looks for. */
const RSA_PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi"];

/** The lines the page prints: the checks' (CATALOG.md, "Output and pass rule"), then the walk's. */
const PAGE_LINE = /^(# |PASS |FAIL |SKIP |POLYJOSE-VERIFY: |PLAYGROUND (ok|bad) |POLYJOSE-PLAYGROUND: )/;

const here = path.dirname(fileURLToPath(import.meta.url));
const say = (line) => console.error(`verify: ${line}`);

const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 12)) {
  say(`Node.js ${process.versions.node} is too old; this app needs 22.12 or later`);
  process.exit(2);
}
const timeout = Number(process.env.RUN_TIMEOUT ?? 120);
if (!Number.isInteger(timeout) || timeout <= 0) {
  say("RUN_TIMEOUT must be a whole number of seconds");
  process.exit(2);
}

function isExecutable(file) {
  try {
    accessSync(file, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findChrome() {
  if (process.env.CHROME) return isExecutable(process.env.CHROME) ? process.env.CHROME : null;
  const mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  if (isExecutable(mac)) return mac;
  for (const name of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
    for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
      if (dir && isExecutable(path.join(dir, name))) return path.join(dir, name);
    }
  }
  return null;
}

const chrome = findChrome();
if (!chrome) {
  say("Chrome not found; set CHROME to the Chrome or Chromium binary");
  process.exit(2);
}

const next = path.join(here, "node_modules", "next", "dist", "bin", "next");
const env = { ...process.env, NEXT_TELEMETRY_DISABLED: "1" };
delete env.POLYJOSE_SERVER_JWKS; // the server gets this run's keys below, and the build none

// The server's keys for this run: two new P-256 keys (RFC 7518 §6.2), as a private JWK Set
// (RFC 7517 §5) for POLYJOSE_SERVER_JWKS. They are test keys for this run only.
const serverJwks = {
  keys: [
    { ...(await jwkGenerateEc("P-256")), alg: "ES256" },
    { ...(await jwkGenerateEc("P-256")), alg: "ECDH-ES+A256KW" },
  ],
};
const serverSecrets = serverJwks.keys.map((key) => key.d);

// The RSA test key's private values, read from the page's source.
const testKeySource = readFileSync(path.join(here, "lib", "browser", "test-keys.ts"), "utf8");
const rsaSecrets = RSA_PRIVATE_MEMBERS.map((member) => new RegExp(`"${member}": "([A-Za-z0-9_-]+)"`).exec(testKeySource)?.[1]);
if ([...serverSecrets, ...rsaSecrets].some((value) => typeof value !== "string" || value.length < 16)) {
  say("could not read the server keys' d or the RSA test key's private values");
  process.exit(2);
}

// 1. Build. Its progress goes to stderr; stdout carries only the page's lines.
const build = spawnSync(process.execPath, [next, "build"], { cwd: here, env, stdio: ["ignore", 2, 2] });
if (build.status !== 0) {
  say("next build failed");
  process.exit(build.status ?? 1);
}

// 2. The browser fetches the .wasm with Subresource Integrity, so the bundler must emit the
//    package's file byte for byte. Say so here rather than as a failed first call.
const sha384 = (file) => createHash("sha384").update(readFileSync(file)).digest("base64");
const packaged = sha384(path.join(here, "node_modules", "@polyjose", "wasm", "polyjose_wasm_bg.wasm"));
const media = path.join(here, ".next", "static", "media");
const emitted = readdirSync(media).filter((name) => name.endsWith(".wasm"));
if (emitted.length !== 1 || sha384(path.join(media, emitted[0])) !== packaged) {
  say(`.next/static/media has ${emitted.length} .wasm file(s), and not one with the package's SHA-384 ${packaged}`);
  process.exit(1);
}
say(`.next/static/media/${emitted[0]} has the package's SHA-384 (${packaged})`);

/** A free TCP port on 127.0.0.1. */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/**
 * Starts `command` in its own process group, so that stopping it stops its children too, and
 * collects its output.
 */
function start(command, args, options) {
  const child = spawn(command, args, { ...options, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  const run = { child, output: "", exited: false };
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => {
      run.output += chunk;
    });
  }
  run.done = new Promise((resolve) => child.on("close", resolve));
  child.on("exit", () => {
    run.exited = true;
  });
  return run;
}

/** Stops a process group this script started: SIGTERM, then SIGKILL after 5 s. */
async function stop(run) {
  if (!run || run.exited) return;
  const signal = (name) => {
    try {
      process.kill(-run.child.pid, name);
    } catch {
      // already gone
    }
  };
  signal("SIGTERM");
  const stopped = await Promise.race([run.done.then(() => true), sleep(5000).then(() => false)]);
  if (!stopped) {
    signal("SIGKILL");
    await run.done;
  }
}

const profile = mkdtempSync(path.join(here, ".verify-"));
let server;
let browser;
async function cleanup() {
  await stop(browser);
  await stop(server);
  rmSync(profile, { recursive: true, force: true });
}
for (const name of ["SIGINT", "SIGTERM"]) {
  process.on(name, () => {
    void cleanup().then(() => process.exit(130));
  });
}

/** The page's lines, in order, from Chrome's log of the console:
 *    [...:INFO:CONSOLE:<n>] "PASS nextjs/jwks/public-only", source: http://127.0.0.1:<port>/... (<n>)
 */
function pageLines() {
  const lines = [];
  for (const line of browser.output.split("\n")) {
    const m = line.match(/:CONSOLE[^\]]*\] "(.*)", source: /);
    if (m && PAGE_LINE.test(m[1])) lines.push(m[1]);
  }
  return lines;
}

const deadline = Date.now() + timeout * 1000;
let final;
let walkFinal;
try {
  // 3. Start the server and wait until it answers.
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  server = start(process.execPath, [next, "start", "-H", "127.0.0.1", "-p", String(port)], {
    cwd: here,
    env: { ...env, POLYJOSE_SERVER_JWKS: JSON.stringify(serverJwks) },
  });
  let up = false;
  while (!up && !server.exited && Date.now() < deadline) {
    try {
      up = (await fetch(`${base}/`)).ok;
    } catch {
      // not listening yet
    }
    if (!up) await sleep(200);
  }

  // 4. Load the page. The flags keep Chrome off the network apart from the page.
  if (up) {
    browser = start(chrome, [
      "--headless=new", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
      "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync",
      "--disable-gpu", "--enable-logging=stderr", "--v=0", `${base}/?verify=1&demo=1`,
    ], {});
    while (Date.now() < deadline && !browser.exited) {
      const lines = pageLines();
      final = lines.findLast((line) => line.startsWith("POLYJOSE-VERIFY: "));
      walkFinal = lines.findLast((line) => line.startsWith("POLYJOSE-PLAYGROUND: "));
      if (final && walkFinal) break;
      await sleep(100);
    }
  } else if (!server.exited) {
    say("the server did not answer in time");
  } else {
    say("next start stopped:");
    console.error(server.output.split("\n").slice(-20).join("\n"));
  }
} finally {
  await cleanup();
}

// Every check line, and of the walk's lines only the ones that didn't give the expected outcome.
const lines = browser ? pageLines() : [];
for (const line of lines) if (!line.startsWith("PLAYGROUND ok ")) console.log(line);

if (!final || !walkFinal) {
  const why = Date.now() >= deadline ? "timeout" : "no result";
  if (!final) console.log(`POLYJOSE-VERIFY: 0/${EXPECTED_CHECKS} PASS (${why})`);
  if (!walkFinal) console.log(`POLYJOSE-PLAYGROUND: 0/${EXPECTED_WALK_STEPS} OK (${why})`);
  say(why === "timeout" ? `no result line within ${timeout}s` : "the server or Chrome stopped before the result lines");
  process.exit(1);
}

// 5. The secrets scan (PLAYGROUND.md, "Secrets"): never a private member, a private value of the
//    server's keys or the RSA test key, or an unhandled polyjose error, in the browser console or
//    the server output. Only counts are printed, never the lines or the values.

/** A captured output as log entries: Chrome's console lines as their message, joined parts. */
function entries(text, fromChrome) {
  const lines = text.split("\n").map((line) => (fromChrome ? (line.match(/:CONSOLE[^\]]*\] "(.*)", source: /)?.[1] ?? line) : line));
  return joinLogEntries(lines);
}

/** lib/shared.ts `joinLogEntries`: each `LOG <tap>.<step> + …` part joined back onto its entry. */
function joinLogEntries(lines) {
  const joined = [];
  let prefix;
  for (const line of lines) {
    const part = /^(LOG \S+) \+ (.*)$/.exec(line);
    if (part && part[1] === prefix && joined.length > 0) {
      joined[joined.length - 1] += part[2];
      continue;
    }
    joined.push(line);
    prefix = /^(LOG \S+) /.exec(line)?.[1];
  }
  return joined;
}

const outputs = [
  ["the browser console", entries(browser.output, true)],
  ["the server output", entries(server.output, false)],
];
let clean = true;
for (const [where, text] of outputs) {
  const found = {
    member: text.filter((entry) => SECRETS.test(entry)).length,
    server: text.filter((entry) => serverSecrets.some((value) => entry.includes(value))).length,
    rsa: text.filter((entry) => rsaSecrets.some((value) => entry.includes(value))).length,
  };
  const logEntries = text.filter((entry) => /^LOG \d/.test(entry)).length;
  const matched = found.member + found.server + found.rsa;
  if (matched > 0) clean = false;
  say(`the secrets scan read ${text.length} entries (${logEntries} LOG) from ${where}: member ${found.member}, server-key value ${found.server}, RSA test-key value ${found.rsa}`);
}
// The server must have used the keys above, or their values were never there to find.
const configured = /^LOG 0\.1 server-keys source=POLYJOSE_SERVER_JWKS /m.test(server.output);
if (!configured) {
  clean = false;
  say("the server didn't log server-keys source=POLYJOSE_SERVER_JWKS");
}
say(clean ? `the secrets scan found nothing (${serverSecrets.length} server-key values, ${rsaSecrets.length} RSA test-key values)` : "the secrets scan found something; see the counts above");

// Exit 0 only for P/R PASS with P = R = EXPECTED_CHECKS (CATALOG.md, "Output and pass rule"),
// and N/M OK with N = M = EXPECTED_WALK_STEPS (PLAYGROUND.md, "Demo walk"). Each result line
// must agree with the lines above it.
const count = (prefix) => lines.filter((line) => line.startsWith(prefix)).length;
const m = final.match(/^POLYJOSE-VERIFY: (\d+)\/(\d+) PASS/);
const [passed, ran] = m ? [Number(m[1]), Number(m[2])] : [0, 0];
if (ran !== EXPECTED_CHECKS) say(`${ran} checks ran; this app has ${EXPECTED_CHECKS}`);
const checksAgree = count("PASS ") === passed && count("FAIL ") === ran - passed && count("SKIP ") === 0;
if (!checksAgree) say("the POLYJOSE-VERIFY line doesn't agree with the PASS and FAIL lines above it");

const w = walkFinal.match(/^POLYJOSE-PLAYGROUND: (\d+)\/(\d+) OK$/);
const [ok, walked] = w ? [Number(w[1]), Number(w[2])] : [0, 0];
if (walked !== EXPECTED_WALK_STEPS) say(`the demo walk had ${walked} steps; this app has ${EXPECTED_WALK_STEPS}`);
const walkAgrees = count("PLAYGROUND ok ") === ok && count("PLAYGROUND bad ") === walked - ok;
if (!walkAgrees) say("the POLYJOSE-PLAYGROUND line doesn't agree with the walk's lines above it");

const checksPass = passed === ran && ran === EXPECTED_CHECKS && checksAgree;
const walkPasses = ok === walked && walked === EXPECTED_WALK_STEPS && walkAgrees;
process.exitCode = clean && checksPass && walkPasses ? 0 : 1;

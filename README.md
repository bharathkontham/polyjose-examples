# polyjose examples

Complete example apps for [polyjose](https://github.com/bharathkontham/polyjose), the pure-Rust JOSE library (JWS, JWE, JWK, JWT), on every platform it ships for:

| Folder | App | Package |
|---|---|---|
| [`node/`](node/README.md) | `polyjose-examples-node`, a Node.js script (JavaScript, no build step) | [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) |
| [`node-ts/`](node-ts/README.md) | `polyjose-examples-node-ts`, the same Node.js examples in strict TypeScript | [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) |
| [`nestjs/`](nestjs/README.md) | `polyjose-examples-nestjs`, a NestJS service: signing keys from configuration, a public JWK Set, a token endpoint and a JWT guard | [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) |
| [`nextjs/`](nextjs/README.md) | `polyjose-examples-nextjs`, a Next.js app: tokens crossing between the browser and route handlers, and an interactive playground | [`@polyjose/wasm`](https://www.npmjs.com/package/@polyjose/wasm) in the browser, [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) on the server |
| [`web/`](web/README.md) | `polyjose-examples-web`, a web page (WebAssembly) | [`@polyjose/wasm`](https://www.npmjs.com/package/@polyjose/wasm) |
| [`ios/`](ios/README.md) | `polyjose-examples-ios`, a SwiftUI app | the `polyjose` Swift package |
| [`android/`](android/README.md) | `polyjose-examples-android`, a Kotlin app | [`dev.polyjose:polyjose`](https://central.sonatype.com/artifact/dev.polyjose/polyjose) |

Each app is organised by developer task: one example file per task, which you can read and copy on its own. Each app also runs every example as a check and reports the result, so the examples are known to work with the release they pin (polyjose **0.6.0**). The checks are the same on every platform, plus platform-key checks on iOS and Android; the NestJS service runs its own twelve, and the Next.js app its own nine. [CATALOG.md](CATALOG.md) lists them.

## How do I…?

| Task | Node.js | Node.js, TypeScript | Web | iOS | Android |
|---|---|---|---|---|---|
| Sign and verify a JWS | [node](node/README.md#sign-and-verify-a-jws) | [node-ts](node-ts/README.md#sign-and-verify-a-jws) | [web](web/README.md#sign-and-verify-a-jws) | [ios](ios/README.md#sign-and-verify-a-jws) | [android](android/README.md#sign-and-verify-a-jws) |
| Issue and validate a JWT | [node](node/README.md#issue-and-validate-a-jwt) | [node-ts](node-ts/README.md#issue-and-validate-a-jwt) | [web](web/README.md#issue-and-validate-a-jwt) | [ios](ios/README.md#issue-and-validate-a-jwt) | [android](android/README.md#issue-and-validate-a-jwt) |
| Reject tokens with an allow-list | [node](node/README.md#reject-tokens-with-an-allow-list) | [node-ts](node-ts/README.md#reject-tokens-with-an-allow-list) | [web](web/README.md#reject-tokens-with-an-allow-list) | [ios](ios/README.md#reject-tokens-with-an-allow-list) | [android](android/README.md#reject-tokens-with-an-allow-list) |
| Encrypt and decrypt (JWE) | [node](node/README.md#encrypt-and-decrypt-jwe) | [node-ts](node-ts/README.md#encrypt-and-decrypt-jwe) | [web](web/README.md#encrypt-and-decrypt-jwe) | [ios](ios/README.md#encrypt-and-decrypt-jwe) | [android](android/README.md#encrypt-and-decrypt-jwe) |
| Create keys and use a JWK Set | [node](node/README.md#create-keys-and-use-a-jwk-set) | [node-ts](node-ts/README.md#create-keys-and-use-a-jwk-set) | [web](web/README.md#create-keys-and-use-a-jwk-set) | [ios](ios/README.md#create-keys-and-use-a-jwk-set) | [android](android/README.md#create-keys-and-use-a-jwk-set) |
| Sign and verify with ML-DSA (post-quantum) | [node](node/README.md#sign-and-verify-with-ml-dsa-post-quantum) | [node-ts](node-ts/README.md#sign-and-verify-with-ml-dsa-post-quantum) | [web](web/README.md#sign-and-verify-with-ml-dsa-post-quantum) | [ios](ios/README.md#sign-and-verify-with-ml-dsa-post-quantum) | [android](android/README.md#sign-and-verify-with-ml-dsa-post-quantum) |
| Reuse a key object | [node](node/README.md#reuse-a-key-object) | [node-ts](node-ts/README.md#reuse-a-key-object) | [web](web/README.md#reuse-a-key-object) | [ios](ios/README.md#reuse-a-key-object) | [android](android/README.md#reuse-a-key-object) |
| Decode a token before verifying it | [node](node/README.md#decode-a-token-before-verifying-it) | — | [web](web/README.md#decode-a-token-before-verifying-it) | [ios](ios/README.md#decode-a-token-before-verifying-it) | [android](android/README.md#decode-a-token-before-verifying-it) |
| Use a platform key store ([checks](CATALOG.md#platform-key-checks)) | — | — | — | [ios](ios/README.md#use-a-platform-key-store) | [android](android/README.md#use-a-platform-key-store) |
| Try every algorithm and key store in the playground | — | — | [nextjs](nextjs/README.md#the-playground) | [PLAYGROUND.md](PLAYGROUND.md) | [PLAYGROUND.md](PLAYGROUND.md) |

To serve a JWK Set, issue tokens and protect routes in a Node.js service, see the [NestJS example](nestjs/README.md) and its [checks](CATALOG.md#nestjs-service-checks).

To pass tokens between a browser and a server, and to try every algorithm polyjose offers in a browser, see the [Next.js example](nextjs/README.md), its [checks](CATALOG.md#nextjs-checks) and its [playground notes](PLAYGROUND.md#web-notes).

The platform key store examples and the playground are in the iOS and Android apps: one file per key store, which the [platform-key checks](CATALOG.md#platform-key-checks) run, and the playground's tabs next to the checks, which [PLAYGROUND.md](PLAYGROUND.md) describes. The decode example is not in the apps yet; the decode sections say so.

Every example passes an explicit algorithm allow-list to verify and decrypt (RFC 8725 §3.1), never accepts `alg: none`, and never logs key material. Keys are generated at run time, except two RSA keys copied from the RFCs, which are labelled **test keys, never use in production**.

polyjose's ML-DSA (post-quantum) signatures come from the RustCrypto `ml-dsa` crate, which has no independent security audit, and ML-DSA tokens are large (an ML-DSA-65 signature is 3309 bytes, against 64 for ES256); the ML-DSA examples say so where they start. Every example that makes a key object (`Key`, `KeySet`) releases it.

## Run an app

Each app has one command that builds it, runs every check without a user interface, and prints one line per check, then a final line:

```
POLYJOSE-VERIFY: 47/47 PASS
```

It exits 0 only when every check that ran passed and every check of the platform either ran or was skipped (a skip needs hardware or an OS level the device lacks). The format and the rules are in [CATALOG.md](CATALOG.md#output-and-pass-rule).

| App | Needs | Run |
|---|---|---|
| Node.js | Node.js 22.12 or later | `cd node && npm ci --ignore-scripts && npm run verify` (ends `POLYJOSE-VERIFY: 47/47 PASS`) |
| Node.js, TypeScript | Node.js 22.18 or later | `cd node-ts && npm ci --ignore-scripts && npm run verify` (ends `POLYJOSE-VERIFY: 47/47 PASS`) |
| NestJS | Node.js 22.12 or later | `cd nestjs && npm ci --ignore-scripts && npm run verify` (ends `POLYJOSE-VERIFY: 12/12 PASS`) |
| Next.js | Node.js 22.12 or later, and Google Chrome or Chromium (`CHROME` names its binary) | `cd nextjs && npm ci --ignore-scripts && npm run verify` (prints `POLYJOSE-VERIFY: 9/9 PASS`, then `POLYJOSE-PLAYGROUND: 350/350 OK`) |
| Web | Node.js 22.12 or later, and Google Chrome (`CHROME` names its binary) | `web/run.sh` (ends `POLYJOSE-VERIFY: 47/47 PASS`) |
| iOS | macOS with Xcode and an iOS Simulator (`DEVELOPER_DIR` selects the Xcode) | `ios/run.sh` (57 checks; ends `POLYJOSE-VERIFY: 57/57 PASS` on the Simulator) |
| Android | A JDK (`JAVA_HOME`) and the Android SDK with an emulator (`ANDROID_HOME`) | `android/run.sh` (57 checks; ends `POLYJOSE-VERIFY: 55/55 PASS (2 skipped)` on an emulator without StrongBox) |

Each app's README says how to run it by hand as well (in a browser, from Xcode on an iPhone, from Android Studio), and what each run shows.

## Build against a polyjose checkout

By default each app uses the published polyjose release, pinned in one place per platform (`node/package.json`, `web/package.json`, the iOS project's Swift package requirement, `android/build.gradle.kts`). To try the apps against unreleased polyjose code instead, point `POLYJOSE_SRC` at a polyjose checkout:

```sh
POLYJOSE_SRC=../../polyjose web/run.sh
cd node && npm ci --ignore-scripts && POLYJOSE_SRC=../../polyjose npm run verify
```

The app then builds polyjose from that checkout with polyjose's own build scripts, which need the toolchains in polyjose's `CONTRIBUTING.md`. The checkout is never written to. A relative `POLYJOSE_SRC` is resolved from the app's folder. `node-ts/`, `nestjs/` and `nextjs/` run against the published packages only.

## License

[MIT](LICENSE).

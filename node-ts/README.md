# polyjose example app for Node.js, in TypeScript

`polyjose-examples-node-ts` uses [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) 0.6.0, its only dependency, and the types it ships (`Key`, `KeySet`, `JwkObject`, `JwsVerified`, `JwtVerified`, `JweDecrypted`, `PolyjoseError`, `ErrorCode`, ...). Each file in [`examples/`](examples/) answers one "How do I…?" question, imports `@polyjose/node` directly, and can be copied into your project. [`verify.ts`](verify.ts) runs every check of the [catalog](../CATALOG.md) through those files.

The code is strict TypeScript (`strict`, `noUncheckedIndexedAccess`; see [`tsconfig.json`](tsconfig.json)) with no `any`. There is no build step: Node.js runs the `.ts` files directly, by type stripping, and `tsc --noEmit` only checks the types. So the files use only erasable syntax (`erasableSyntaxOnly`), import types with `import type` (`verbatimModuleSyntax`), and import each other with the `.ts` extension (`allowImportingTsExtensions`). The dev dependencies are `typescript` and `@types/node`, nothing else.

For the same examples in plain JavaScript, with no build step and no types, see [`node/`](../node/README.md).

Needs Node.js 22.18 or later, where type stripping is on by default. On Node.js 22.12 to 22.17 it is behind the `--experimental-strip-types` flag:

```sh
npx tsc --noEmit && node --experimental-strip-types run.ts
```

## Run it

```sh
npm ci --ignore-scripts
npm run verify
```

`npm ci --ignore-scripts` installs the pinned versions from `package-lock.json`, running no install script. `npm run verify` type-checks everything with `tsc --noEmit`, then runs [`run.ts`](run.ts), which runs [`verify.ts`](verify.ts). That prints one line per check and ends with:

```
POLYJOSE-VERIFY: 47/47 PASS
```

The check ids and their order are the same as in `node/`. It exits 0 only when all 47 checks of the catalog ran and passed (1–34 and 45–57; the numbers 35–44 are the iOS and Android platform-key checks). When they take longer than `RUN_TIMEOUT` seconds (default 120), it stops them, prints `POLYJOSE-VERIFY: 0/47 PASS (timeout)` and exits 1. The output format is described in [CATALOG.md](../CATALOG.md#output-and-pass-rule).

This app runs against the published package only. To try a local polyjose build, use `node/` (`POLYJOSE_SRC`, see its README).

## How do I…?

Every verify and decrypt call passes an explicit `allowedAlgs` (and `allowedEnc` for JWE), never one taken from the token (RFC 8725 §3.1). `@polyjose/node`'s types make both lists required, so leaving one out does not compile. Every function cites the RFC section it implements.

### Sign and verify a JWS

[`examples/sign-verify-jws.ts`](examples/sign-verify-jws.ts): a key pair for each algorithm (HS256, RS256, PS256, ES256, ES384, ES512, EdDSA; the `JwsAlg` type), compact signing and verification, and a general JSON JWS with two signers (RFC 7515).
Checks: `jws/sign-verify/*`, `jws/json/general-two-signers`.

### Issue and validate a JWT

[`examples/sign-verify-jwt.ts`](examples/sign-verify-jwt.ts): issue a JWT with `iss`, `aud` and `exp`, validate it with one key, or with a JWK Set where the token's `kid` picks the key (RFC 7519, RFC 7517 §5).
Checks: `jwt/sign-verify/*`, `jwt/verify-with-jwks/selects-by-kid`.

### Reject tokens with an allow-list

[`examples/verify-allow-list.ts`](examples/verify-allow-list.ts): handle a refused token by its stable `PolyjoseError` code, typed as `ErrorCode`: an algorithm outside the list, `alg: none`, a changed payload, the wrong key, a key of the wrong family, an expired JWT, the wrong audience (RFC 8725).
Checks: `jws/verify/rejects-*`, `jwt/verify/rejects-*`.

### Encrypt and decrypt (JWE)

[`examples/encrypt-decrypt.ts`](examples/encrypt-decrypt.ts): encrypt to a recipient's public key with `ECDH-ES+A256KW` and `A256GCM` on P-256, P-384, P-521 or X25519, and decrypt with allow-lists (RFC 7516, RFC 7518 §4.6).
Checks: `jwe/ecdh-es-a256kw/*`, `jwe/decrypt/rejects-*`.

### Create keys and use a JWK Set

[`examples/keys-jwks.ts`](examples/keys-jwks.ts): generate an EC key, take its public half, compute its RFC 7638 thumbprint, export and import PKCS#8 PEM, build a public JWK Set and select a key from it by `kid` (RFC 7517).
Checks: `jwk/generate/ec-p-256`, `jwk/thumbprint/rfc7638`, `jwk/pem/round-trip`, `jwks/select/by-kid`.

### Sign and verify with ML-DSA (post-quantum)

[`examples/sign-verify-mldsa.ts`](examples/sign-verify-mldsa.ts): generate an ML-DSA key as an `AKP` JWK, sign and verify a compact JWS with ML-DSA-44, -65 or -87 and a JWT with ML-DSA-65, refuse an ML-DSA token when the allow-list doesn't name its parameter set, and publish the public key in a JWK Set beside an EC key and verify through the set (RFC 9964, RFC 7517 §5).

- polyjose's ML-DSA comes from the RustCrypto `ml-dsa` crate, which has **no independent security audit**. Weigh this before you rely on it.
- ML-DSA tokens are large: signatures of 2420, 3309 and 4627 bytes and public keys of 1312, 1952 and 2592 bytes for ML-DSA-44, -65 and -87, against 64 bytes for an ES256 signature.
- `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are three algorithms: an allow-list accepts only the ones it names.

Checks: `jwk/generate/akp-ml-dsa-65`, `jws/sign-verify/ml-dsa-*`, `jwt/sign-verify/ml-dsa-65`, `jws/verify/rejects-ml-dsa-not-allowed`, `jwt/verify-with-jwks/ml-dsa-beside-ec`.

### Reuse a key object

[`examples/reuse-key-object.ts`](examples/reuse-key-object.ts): parse a JWK once with `Key.fromJwk(jwk, "ES256")`, read its public members, sign and verify several tokens with it, verify through a `KeySet.fromJwks` key set, and release each with `dispose()`. A key bound to another algorithm is refused with `KeyAlgorithmMismatch`, and a released key fails with `InvalidKey`. Release is the only timely wipe of a key object's secret: garbage collection may never run. The example releases keys in `finally`, which works on Node.js 22. `using` does the same on Node.js 24 and later: type stripping leaves it to the runtime, and `@polyjose/node`'s types declare `Symbol.dispose`.
Checks: `key/from-jwk/*`, `key/jws/sign-verify-many`, `key/jwt/sign-verify`, `key-set/from-jwks/selects-by-kid`, `key/release/then-invalid-key`.

### Use a platform key store

Not on Node.js: platform key stores are an iOS and Android feature (see [ios](../ios/README.md) and [android](../android/README.md)).

## Copying a file into your project

Each example imports only `@polyjose/node`, except that `sign-verify-jws.ts` takes its RSA test key from `test-keys.ts`; replace that with your own key. To run `.ts` files the same way, use the compiler options of [`tsconfig.json`](tsconfig.json). If you compile to JavaScript instead, drop `noEmit` and `allowImportingTsExtensions` and set `rewriteRelativeImportExtensions`, so that the `.ts` imports become `.js`.

## Test keys

[`examples/test-keys.ts`](examples/test-keys.ts) holds two keys copied from the RFCs: the RFC 7515 Appendix A.2 RSA key (polyjose 0.6.0 cannot generate RSA keys) and the RFC 7638 §3.1 key. They are published: **test keys, never use them in production.** Every other key is generated at run time.

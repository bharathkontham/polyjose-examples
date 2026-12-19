# polyjose example app for NestJS

`polyjose-examples-nestjs` is a small NestJS service that issues and validates JWTs with [`@polyjose/node`](https://www.npmjs.com/package/@polyjose/node) 0.6.0. It shows the patterns a backend copies:

- signing keys loaded from configuration, with rotation;
- keys held as key objects: the signing key as a `Key`, the published keys as a `KeySet`, parsed once at boot and released when the service shuts down;
- an ML-DSA switch (`POLYJOSE_ML_DSA=1`) that signs with a post-quantum ML-DSA-65 key (RFC 9964);
- a public JWK Set at `/.well-known/jwks.json`;
- a token endpoint shaped like the OAuth 2.0 client credentials grant (RFC 6749 §4.4);
- a guard that validates Bearer tokens with an explicit algorithm allow-list, issuer, audience and clock leeway (RFC 8725 §3.1, §3.8, §3.9);
- errors that leak nothing: a rejected token gets one opaque `invalid_token` (RFC 6750 §3.1), and the polyjose error code goes to the server log only.

It is an example, not an authorization server: one configured client, no user store, no refresh tokens. Needs Node.js 22.12 or later.

## What is where

| File | What it shows |
|---|---|
| [`src/config.ts`](src/config.ts) | Every environment variable, read once at boot. |
| [`src/polyjose/key.service.ts`](src/polyjose/key.service.ts) | `KeyService`: loads the private JWK Set (or generates a key), publishes every key's public half (`jwkToPublic`), and derives the verify allow-list from the keys' `alg`. It holds the signing key as a key object (`Key.fromJwk`, bound to its `alg`) and the published public keys as a key set object (`KeySet.fromJwks`), and releases both with `dispose()` in its `onApplicationShutdown` hook, which wipes the private key. The private key never leaves the service; printing the service (`JSON.stringify`, `util.inspect`) shows only the `kid` (a `Key` itself stringifies to `{}`). |
| [`src/polyjose/token.service.ts`](src/polyjose/token.service.ts) | `TokenService`: issues tokens with `iss`, `sub`, `aud`, `iat` and `exp` = 5 minutes (RFC 7519 §4.1), and validates them with `jwtVerifyWithJwks` and the `KeySet`, 30 s leeway. |
| [`src/polyjose/polyjose.module.ts`](src/polyjose/polyjose.module.ts) | The global `PolyjoseModule` that provides both services. |
| [`src/auth/jwt-auth.guard.ts`](src/auth/jwt-auth.guard.ts) | `JwtAuthGuard`: `Authorization: Bearer` (RFC 6750 §2.1). A rejected token gets 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the fixed body `{"error":"invalid_token"}`; a missing token gets 401 with a bare `WWW-Authenticate: Bearer` and no error code (RFC 6750 §3.1). |
| [`src/auth/claims.decorator.ts`](src/auth/claims.decorator.ts) | `@Claims()`: the validated claims in a handler. |
| [`src/routes/`](src/routes/) | `GET /.well-known/jwks.json`, `POST /token`, `GET /me`. |
| [`src/safe-exception.filter.ts`](src/safe-exception.filter.ts) | Only an error body the app built (`AppHttpException`: the `POST /token` and guard bodies) reaches the client. Any other HTTP error, such as Nest's 404 (which quotes the URL) or the body parser's 413, is answered with `{"statusCode":<status>,"message":"<reason phrase>"}`. Any other error becomes a plain 500; only its name or polyjose code is logged, never its message. |
| [`src/verify.ts`](src/verify.ts) | The checks (below). |

Every verify call passes an explicit `allowedAlgs` built from the service's own keys, never from the token; `none` is never accepted.

The guard is applied per route with `@UseGuards(JwtAuthGuard)`, so the example stays small; a real service would register it globally (`APP_GUARD`) and mark its public routes with an opt-out decorator, so a new route is protected by default.

## Configuration

| Variable | Meaning |
|---|---|
| `POLYJOSE_SIGNING_JWKS` | A private JWK Set (RFC 7517 §5) as JSON text. Each key needs a unique `kid` and an `alg`; symmetric (`oct`) keys are refused, because every key is published. |
| `POLYJOSE_SIGNING_JWKS_FILE` | A path to a file holding that JWK Set, used when `POLYJOSE_SIGNING_JWKS` is unset. |
| `POLYJOSE_ML_DSA` | The ML-DSA switch: `1` turns it on, `0` or unset leaves it off; any other value stops the boot. See [ML-DSA](#ml-dsa). |
| `POLYJOSE_ISSUER` | The `iss` of issued tokens, required on validation. Default `http://localhost:3000`. |
| `POLYJOSE_AUDIENCE` | The `aud` of issued tokens, required on validation. Default `polyjose-examples-nestjs`. |
| `POLYJOSE_DEMO_CLIENT_ID` | The one client `POST /token` serves. Default `demo-client`. |
| `POLYJOSE_DEMO_CLIENT_SECRET` | Its secret, compared in constant time (`crypto.timingSafeEqual` over SHA-256 digests). When unset, `POST /token` refuses every request. |
| `PORT` | The HTTP port, a whole number from 0 to 65535; anything else stops the boot. Default `3000`. |

With neither signing variable set (and the ML-DSA switch off), the service generates an ephemeral ES256 key at boot and logs `ephemeral signing key kid=<kid>` (the kid is the key's RFC 7638 thumbprint). Tokens it signed stop verifying when the process restarts.

At boot, the service signs a token with the first key and verifies it against its own published JWK Set. A key that can't do both (for example `alg: "ECDH-ES"`, `use: "enc"`, or `key_ops: ["sign"]` without `verify`) stops the boot with an error that names the key by its index and `kid` only.

**Rotation.** Do it in two deploys. First add the new private key as a later entry of the JWK Set, after the current one, and wait at least 300 s: verifiers cache the JWK Set for that long (`Cache-Control: max-age=300`), so they all fetch the new key before any token uses it. Then move the new key first and keep the old key after it; the old key's public half is enough. New tokens are signed by the new key, and tokens signed by the old one keep verifying until they expire, because the JWK Set still publishes it and the token's `kid` picks it. Remove the old key once its last token has expired (5 minutes plus the 30 s leeway).

Keep private keys out of source control and out of logs; load them from your secret store into one of the two variables.

**Key objects.** At boot, `KeyService` parses the signing key once into a `Key` (`Key.fromJwk(jwk, alg)`, which also binds it to its `alg`) and the published public keys into a `KeySet` (`KeySet.fromJwks`), and every sign and verify call takes these objects instead of JWK text, so no call parses a JWK again. Key objects keep their key material inside the native addon and show none of it when printed. The service releases both with `dispose()` when it shuts down (`app.close()`, or SIGTERM through `enableShutdownHooks()`): that wipes the private key, and any later use fails with `InvalidKey`. Release is the only timely wipe, because garbage collection may never run. The `KeySet` is built from public JWKs only, since a set keeps the expanded signing key of any private ML-DSA member for as long as it lives. In code where the runtime supports explicit resource management, a short-lived key object can be a `using` declaration instead of a `dispose()` call; this app supports Node.js 22, which doesn't, and its keys live as long as the service anyway.

## ML-DSA

With `POLYJOSE_ML_DSA=1`, the service generates an ML-DSA-65 key at boot (`jwkGenerateForAlg("ML-DSA-65")`, an `AKP` JWK, RFC 9964 §3, §4) and makes it the current key: it signs every new token with `alg: "ML-DSA-65"` (RFC 9964 §5), and the JWK Set publishes it first, with `kty: "AKP"`, `alg`, `kid` (its RFC 7638 thumbprint, over `alg`, `kty` and `pub`, RFC 9964 §6) and `pub`, never `priv`. Keys from `POLYJOSE_SIGNING_JWKS` (or `_FILE`), if set, become previous keys: they are published after it, as public keys, so tokens they signed keep verifying until they expire. The guard's allow-list is still the algorithms of the service's own keys, never the token's header (RFC 8725 §3.1): `["ML-DSA-65"]` when no key is configured, `["ML-DSA-65", "ES256"]` with an ES256 key configured. Like the ephemeral ES256 key, the ML-DSA key lives as long as the process: tokens it signed stop verifying when the service restarts. For a lasting ML-DSA key, leave the switch off and put an `AKP` private JWK with `"alg": "ML-DSA-65"` and a `kid` first in `POLYJOSE_SIGNING_JWKS`.

Before you rely on it:

- polyjose's ML-DSA comes from the RustCrypto `ml-dsa` crate, which has not had an independent security audit.
- ML-DSA tokens are large. An ML-DSA-65 signature is 3309 bytes and its public key 1952 bytes, against 64 bytes for an ES256 signature, so an ML-DSA-65 access token is about 4.6 KB. Check the header size limits of every proxy and server a token passes through.

## Run the checks

```sh
npm ci --ignore-scripts
npm run verify
```

`npm run verify` compiles the service with `tsc` and runs [`src/verify.ts`](src/verify.ts). It boots the service in the same process on a free port, with two ES256 keys generated at run time (the current one signs; the previous one is published as a public key only) and a fixed test client secret, then calls the endpoints with `fetch`. For the last two checks it starts a second instance with `POLYJOSE_ML_DSA=1` and no configured keys, so its one key is a generated ML-DSA-65 key. It prints one line per check and ends with:

```
POLYJOSE-VERIFY: 12/12 PASS
```

The checks on the default instance: `nestjs/jwks/public-only`, `nestjs/token/issues-es256-jwt`, `nestjs/token/rejects-bad-client-secret`, `nestjs/guard/accepts-valid`, `nestjs/guard/rejects-missing`, and `nestjs/guard/rejects-expired`, `-wrong-audience`, `-alg-not-allowed`, `-tampered` and `-unknown-kid`, each of which asserts the 401 challenge and the polyjose code (`TokenExpired`, `InvalidClaim`, `AlgorithmNotAllowed`, `InvalidSignature`, `NoMatchingKey`) in the server log. On the ML-DSA instance: `nestjs/ml-dsa/jwks-publishes-akp` (the first published key is `AKP`, `ML-DSA-65`, with the current key's `kid` and a `pub`, and no key has a private member) and `nestjs/ml-dsa/token-and-guard` (a token from `POST /token` verifies with that instance's JWK Set and `allowedAlgs: ["ML-DSA-65"]`, and `GET /me` accepts it).

It also scans both instances' whole server logs, every response body and both printed forms of each `KeyService` (`JSON.stringify`, `util.inspect`) for private JWK members (`"d":`, `"k":`, `"priv":` and the RSA ones), for the signing keys' actual `d` and `priv` values and for the client secret, and the logs for every issued access token. It prints only counts, in one `# secrets scan: ...` line. One extra request feeds the scan without being a check: `GET /token?...&client_secret=<the test secret>`, a route that doesn't exist, whose 404 body must not echo the URL. It exits 0 only when all 12 checks ran and passed and the scan found nothing. `RUN_TIMEOUT` (seconds, default 120) bounds the run; when it runs out, it prints `POLYJOSE-VERIFY: 0/12 PASS (timeout)` and exits 1. `VERIFY_LOG=1` prints the captured server logs to stderr.

There is no test framework: the app is the test.

## Run the service

```sh
npm ci --ignore-scripts
POLYJOSE_DEMO_CLIENT_SECRET=change-me npm start
# or, signing with a generated ML-DSA-65 key:
POLYJOSE_ML_DSA=1 POLYJOSE_DEMO_CLIENT_SECRET=change-me npm start
```

Then, in another shell:

```sh
# The public JWK Set
curl -s http://localhost:3000/.well-known/jwks.json

# A token for the demo client (RFC 6749 §4.4.2, form-encoded)
TOKEN=$(curl -s -X POST http://localhost:3000/token \
  -d grant_type=client_credentials -d client_id=demo-client -d client_secret=change-me \
  | node -e 'process.stdin.on("data", (d) => console.log(JSON.parse(d).access_token))')

# The protected route: 200 with the claims
curl -s http://localhost:3000/me -H "Authorization: Bearer $TOKEN"

# Without a token, or with a bad one: 401 and the WWW-Authenticate challenge
curl -si http://localhost:3000/me
curl -si http://localhost:3000/me -H "Authorization: Bearer not.a.token"
```

The server log shows why a token was refused (`token rejected code=InvalidBase64`, for the last line); the client only ever sees `invalid_token`.

## Notes

- NestJS 12 is ESM; the build is plain `tsc` with `experimentalDecorators` and `emitDecoratorMetadata` (Nest's own ESM starter settings, plus `strict`). There is no `@nestjs/cli`.
- Only the form body parser is enabled, the one `POST /token` needs.
- `@polyjose/node` is a native addon, so the service runs on Node.js, not on an edge runtime.
- TLS is assumed in front of the service (a load balancer or reverse proxy); it serves plain HTTP. Bearer tokens and the client secret must only travel over TLS (RFC 6750 §5.3, RFC 6749 §2.3.1).
- There is no rate limiting on `POST /token`; a real deployment puts one in front of it, or adds one, against client secret guessing.

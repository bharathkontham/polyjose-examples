// How do I parse a key once and use it for many tokens?
//
// Every operation that takes a JWK parses and checks it again on each call. A key object does
// that once: `await Key.fromJwk(jwk, alg)` parses a JWK (RFC 7517 §4) with the same checks, and
// `await KeySet.fromJwks(jwks)` a JWK Set (RFC 7517 §5). Pass the object where you passed the
// JWK: the `key` of `jwsSignCompact`, `jwsVerifyCompact`, `jwtSign`, `jwtVerify` and the other
// one-key operations, and the `jwks` of `jwtVerifyWithJwks`. Nothing else changes: the same
// options, the same allow-lists, the same error codes.
//
// - `alg` binds the key to that one algorithm: a key of another family, or a JWK whose own
//   `alg` differs, is refused with `KeyAlgorithmMismatch` (RFC 8725 §3.1, RFC 7517 §4.4). A
//   binding never replaces the allow-list of verify and decrypt.
// - A key object returns public data only: `alg()`, `kty()`, `crv()`, `kid()` and `isPrivate()`
//   (synchronous), `publicJwk()` and `thumbprint()` (Promises). `JSON.stringify` gives `{}`.
// - Release each key object with `dispose()` when you are done. That is the only timely wipe of
//   its secret: garbage collection may run late or never. A second `dispose()` does nothing,
//   and every use after it fails with `InvalidKey`.
//
// These examples release keys in `finally`, which works on every Node.js version this app
// supports. Where the runtime supports explicit resource management (Node.js 24 and later),
// `using` does the same at the end of the block:
//
//   using key = await Key.fromJwk(privateJwk, "ES256");
//   const token = await jwsSignCompact(payload, key, { protectedHeader: { alg: "ES256" } });
import { Key, KeySet, jwkToPublic, jwsSignCompact, jwsVerifyCompact, jwtSign, jwtVerify, jwtVerifyWithJwks } from "@polyjose/node";
import type { JsonObject, Jwk, JwkObject, JwkSet, JwsVerified, JwtVerified } from "@polyjose/node";

/** A private key object and its public counterpart, both bound to one algorithm. */
export interface KeyPairObjects {
  signer: Key;
  verifier: Key;
}

/** What a key object tells about itself: public data only. */
export interface KeyInfo {
  alg: string | undefined;
  kty: string;
  crv: string | undefined;
  kid: string | undefined;
  isPrivate: boolean;
  publicJwk: JwkObject;
  thumbprint: string;
}

/** What `validateWithKey` checks: one algorithm, one issuer, one audience. */
export interface KeyValidateOptions {
  alg: string;
  issuer: string;
  audience: string;
}

/** What `validateWithKeySet` checks: the accepted algorithms, one issuer, one audience. */
export interface KeySetValidateOptions {
  allowedAlgs: readonly string[];
  issuer: string;
  audience: string;
}

/**
 * Parses a private JWK and its public half once, both bound to `alg`. The caller disposes of
 * both. If the second parse fails, the first key is released before the error is thrown again.
 */
export async function keyPairObjects(privateJwk: Jwk, alg: string): Promise<KeyPairObjects> {
  const signer = await Key.fromJwk(privateJwk, alg);
  try {
    return { signer, verifier: await Key.fromJwk(await jwkToPublic(privateJwk), alg) };
  } catch (err) {
    signer.dispose();
    throw err;
  }
}

/**
 * Runs `use(key)` with a key object parsed from `jwk` and bound to `alg`, and releases the key
 * afterwards, also when `use` fails. The key must not be kept beyond `use`.
 */
export async function withKey<T>(jwk: Jwk, alg: string, use: (key: Key) => Promise<T>): Promise<T> {
  const key = await Key.fromJwk(jwk, alg);
  try {
    return await use(key);
  } finally {
    key.dispose();
  }
}

/** Runs `use(keySet)` with a key set parsed from `jwks` and releases it afterwards. */
export async function withKeySet<T>(jwks: JwkSet, use: (keySet: KeySet) => Promise<T>): Promise<T> {
  const keySet = await KeySet.fromJwks(jwks);
  try {
    return await use(keySet);
  } finally {
    keySet.dispose();
  }
}

/**
 * What a key object tells about itself. `thumbprint` is the RFC 7638 §3 thumbprint (SHA-256),
 * the same as `jwkThumbprint` of the public JWK.
 */
export async function describeKey(key: Key): Promise<KeyInfo> {
  return {
    alg: key.alg(),
    kty: key.kty(),
    crv: key.crv(),
    kid: key.kid(),
    isPrivate: key.isPrivate(),
    publicJwk: await key.publicJwk(),
    thumbprint: await key.thumbprint(),
  };
}

/** Signs each payload as a compact JWS (RFC 7515 §7.1) with one key object. */
export async function signEach(payloads: readonly Uint8Array[], signer: Key, alg: string): Promise<string[]> {
  const tokens: string[] = [];
  for (const payload of payloads) tokens.push(await jwsSignCompact(payload, signer, { protectedHeader: { alg } }));
  return tokens;
}

/** Verifies a compact JWS with a key object (RFC 7515 §5.2), accepting only `alg` (RFC 8725 §3.1). */
export async function verifyWithKey(token: string, verifier: Key, alg: string): Promise<JwsVerified> {
  return jwsVerifyCompact(token, verifier, { allowedAlgs: [alg] });
}

/** Issues a JWT (RFC 7519 §7.1) with a key object; the key's `kid`, if any, goes in the header. */
export async function issueWithKey(claims: JsonObject, signer: Key, alg: string): Promise<string> {
  return jwtSign(claims, signer, { alg });
}

/** Validates a JWT (RFC 7519 §7.2) with a key object: only `alg`, `issuer` and `audience`. */
export async function validateWithKey(
  token: string,
  verifier: Key,
  { alg, issuer, audience }: KeyValidateOptions,
): Promise<JwtVerified> {
  return jwtVerify(token, verifier, { allowedAlgs: [alg], issuers: [issuer], audiences: [audience] });
}

/**
 * Validates a JWT with a key set (RFC 7517 §5): the token's `kid` picks the key (RFC 7515
 * §4.1.4), and `allowedAlgs` still decides the algorithm (RFC 8725 §3.1).
 */
export async function validateWithKeySet(
  token: string,
  keySet: KeySet,
  { allowedAlgs, issuer, audience }: KeySetValidateOptions,
): Promise<JwtVerified> {
  return jwtVerifyWithJwks(token, keySet, { allowedAlgs, issuers: [issuer], audiences: [audience] });
}

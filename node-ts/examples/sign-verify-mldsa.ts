// How do I sign and verify with ML-DSA, the post-quantum signature algorithm?
//
// ML-DSA (FIPS 204) in JOSE is specified by RFC 9964. It has three parameter sets, and each is
// its own JOSE algorithm: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. Their keys are JWKs of key
// type `AKP` (RFC 9964 §3): `alg` names the parameter set, `pub` is the public key and `priv`,
// the secret, is a 32-byte seed (RFC 9964 §4). An AKP key signs and verifies only the algorithm
// its `alg` names. Everything else is the JWS and JWT you know: the same functions, with the
// algorithm as a string and the key as a JWK (or a key object, see reuse-key-object.ts).
//
// Before you use it:
// - polyjose's ML-DSA comes from the RustCrypto `ml-dsa` crate, which has NO INDEPENDENT
//   SECURITY AUDIT. polyjose tests it against the RFC 9964 examples, Wycheproof and NIST
//   vectors, but that is test evidence, not an audit. Weigh this before you rely on it.
// - ML-DSA tokens are large. Signatures are 2420, 3309 and 4627 bytes and public keys 1312,
//   1952 and 2592 bytes for ML-DSA-44, -65 and -87, against 64 bytes for an ES256 signature.
//   An ML-DSA-65 JWT with a few claims is about 4.5 KB: too large for a 4 KB cookie.
// - Like every algorithm, ML-DSA verifies only when your allow-list names it, and names the
//   parameter set: `allowedAlgs: ["ML-DSA-65"]` does not accept an ML-DSA-44 token
//   (RFC 8725 §3.1).
// - Signing is hedged: each signature mixes in fresh randomness from the OS (FIPS 204 §3.4),
//   so two signatures of the same input differ, and both verify.
// - AKP keys have no PEM or DER form in polyjose: store and exchange them as JWKs.
import { jwkGenerateForAlg, jwkToPublic, jwsSignCompact, jwsVerifyCompact, jwtSign, jwtVerify, jwtVerifyWithJwks } from "@polyjose/node";
import type { JsonObject, Jwk, JwkObject, JwkSet, JwsVerified, JwtVerified } from "@polyjose/node";

/** The three ML-DSA algorithms (RFC 9964 §5). */
export const ML_DSA_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type MlDsaAlg = (typeof ML_DSA_ALGS)[number];

/** An ML-DSA key pair as AKP JWKs. */
export interface MlDsaKeyPair {
  /** Holds `priv`, the secret seed: never log it, send it or publish it. */
  privateKey: JwkObject;
  /** `kty`, `alg` and `pub` only. */
  publicKey: JwkObject;
}

/** A key and the `kid` (RFC 7517 §4.5) it gets in a JWK Set. */
export interface PublishEntry {
  kid: string;
  key: Jwk;
}

/** What `validateMlDsaToken` checks: one algorithm, one issuer, one audience. */
export interface MlDsaValidateOptions {
  alg: MlDsaAlg;
  issuer: string;
  audience: string;
}

/** What `validateWithMixedJwks` checks: every accepted algorithm, one issuer, one audience. */
export interface MixedValidateOptions {
  allowedAlgs: readonly string[];
  issuer: string;
  audience: string;
}

/**
 * A new ML-DSA key pair as AKP JWKs (RFC 9964 §3, §4), from 32 bytes of the OS random number
 * generator.
 */
export async function mlDsaKeyPair(alg: MlDsaAlg = "ML-DSA-65"): Promise<MlDsaKeyPair> {
  const privateKey = await jwkGenerateForAlg(alg);
  return { privateKey, publicKey: await jwkToPublic(privateKey) };
}

/** Signs `payload` as a compact JWS (RFC 7515 §7.1) with `alg` (RFC 9964 §5). */
export async function signMlDsa(payload: Uint8Array, privateKey: Jwk, alg: MlDsaAlg): Promise<string> {
  return jwsSignCompact(payload, privateKey, { protectedHeader: { alg } });
}

/**
 * Verifies a compact ML-DSA JWS with the public key (RFC 7515 §5.2), accepting only `alg`
 * (RFC 8725 §3.1).
 */
export async function verifyMlDsa(token: string, publicKey: Jwk, alg: MlDsaAlg): Promise<JwsVerified> {
  return jwsVerifyCompact(token, publicKey, { allowedAlgs: [alg] });
}

/** Issues a JWT (RFC 7519 §7.1) signed with ML-DSA. The key's `kid`, if any, goes in the header. */
export async function issueMlDsaToken(claims: JsonObject, privateKey: Jwk, alg: MlDsaAlg): Promise<string> {
  return jwtSign(claims, privateKey, { alg });
}

/** Validates an ML-DSA JWT with one key (RFC 7519 §7.2): only `alg`, `issuer` and `audience`. */
export async function validateMlDsaToken(
  token: string,
  publicKey: Jwk,
  { alg, issuer, audience }: MlDsaValidateOptions,
): Promise<JwtVerified> {
  return jwtVerify(token, publicKey, { allowedAlgs: [alg], issuers: [issuer], audiences: [audience] });
}

/**
 * A public JWK Set (RFC 7517 §5) that publishes ML-DSA keys beside classic ones, as an issuer
 * moving to post-quantum signatures does. Only each key's public half goes in the set.
 */
export async function publishBeside(entries: readonly PublishEntry[]): Promise<{ keys: JwkObject[] }> {
  const keys: JwkObject[] = [];
  for (const { kid, key } of entries) keys.push({ ...(await jwkToPublic(key)), kid });
  return { keys };
}

/**
 * Validates a JWT against a JWK Set that holds ML-DSA and classic keys. The token's `kid` picks
 * the key (RFC 7515 §4.1.4); `allowedAlgs` lists every algorithm you accept, for example
 * `["ES256", "ML-DSA-65"]` while both kinds of token are in use.
 */
export async function validateWithMixedJwks(
  token: string,
  jwks: JwkSet,
  { allowedAlgs, issuer, audience }: MixedValidateOptions,
): Promise<JwtVerified> {
  return jwtVerifyWithJwks(token, jwks, { allowedAlgs, issuers: [issuer], audiences: [audience] });
}

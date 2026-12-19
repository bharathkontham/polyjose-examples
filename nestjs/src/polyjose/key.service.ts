// The service's signing keys: loaded once at boot, the first key signs, every key is published.
//
// The keys are held as polyjose key objects: the signing key as a `Key` (parsed once, bound to its
// `alg`) and the published keys as a `KeySet` of their public halves, which the guard verifies
// with. Both hold their key material in the native addon, never in a JavaScript property, and are
// released (`dispose()`) when the application shuts down, which wipes the private key. The
// private JWK objects they were made from are dropped after boot. (Where the runtime supports
// explicit resource management, a scoped key can be a `using` declaration instead; this service's
// keys live as long as the service, so a lifecycle hook releases them.)
//
// Rotation, in two deploys: first add the new key after the current one, so verifiers that cache
// the JWK Set (300 s, jwks.controller.ts) fetch it before any token uses it; then move it first
// and keep the old one after it (its public half is enough). Tokens signed by the old key keep
// verifying until they expire, because the JWK Set still publishes it and the token's `kid`
// (RFC 7515 §4.1.4) selects it.
import { readFile } from "node:fs/promises";
import { inspect } from "node:util";

import { Inject, Injectable, Logger, type OnApplicationShutdown, type OnModuleInit } from "@nestjs/common";
import {
  Key,
  KeySet,
  PolyjoseError,
  jwkGenerateForAlg,
  jwkParse,
  jwkThumbprint,
  jwkToPublic,
  jwtSign,
  jwtVerifyWithJwks,
  type JsonObject,
  type JwkObject,
  type JwkSetObject,
} from "@polyjose/node";

import { POLYJOSE_CONFIG, type PolyjoseConfig } from "../config.js";

/** A boot-time configuration problem. The message never quotes the key material. */
export class KeyConfigError extends Error {
  override readonly name = "KeyConfigError";
}

/** A key from the configuration or generated at boot, before the service takes it over. */
interface ConfiguredKey {
  readonly jwk: JwkObject;
  readonly kid: string;
  readonly alg: string;
}

/** The key that signs new tokens, as a key object bound to its `alg` (RFC 8725 §3.1). */
interface SigningKey {
  readonly key: Key;
  readonly kid: string;
  readonly alg: string;
}

/** The JWS `alg` of the ML-DSA switch's key: ML-DSA-65 (RFC 9964 §5). */
const ML_DSA_ALG = "ML-DSA-65";

@Injectable()
export class KeyService implements OnModuleInit, OnApplicationShutdown {
  readonly #logger = new Logger(KeyService.name);
  // Private (#) fields: they are not enumerable properties, so `JSON.stringify` and
  // `util.inspect` never reach them; toJSON and inspect.custom below say so explicitly. The key
  // objects in them show no key material either way (a `Key` stringifies to `{}`).
  readonly #source: PolyjoseConfig["signingKeys"];
  readonly #mlDsa: boolean;
  readonly #generateKey: (alg: string) => Promise<JwkObject>;
  readonly #issuer: string;
  readonly #audience: string;
  #signing: SigningKey | undefined;
  #verifyKeys: KeySet | undefined;
  #publicJwks: JwkSetObject = { keys: [] };
  #allowedAlgs: readonly string[] = [];

  constructor(@Inject(POLYJOSE_CONFIG) config: PolyjoseConfig) {
    this.#source = config.signingKeys;
    this.#mlDsa = config.mlDsa;
    this.#generateKey = config.generateKey ?? jwkGenerateForAlg;
    this.#issuer = config.issuer;
    this.#audience = config.audience;
  }

  async onModuleInit(): Promise<void> {
    const text = await this.#readSource();
    const configured = text === undefined ? [] : await parseKeySet(text);
    // The ML-DSA switch puts a generated ML-DSA-65 key first and keeps the configured keys after it
    // as previous keys; with no key configured and the switch off, an ES256 key is generated.
    const generatedAlg = this.#mlDsa ? ML_DSA_ALG : configured.length === 0 ? "ES256" : undefined;
    const keys = generatedAlg === undefined ? configured : [await generatedKey(generatedAlg, this.#generateKey), ...configured];
    const first = keys[0];
    if (first === undefined) throw new KeyConfigError("the signing JWK Set has no keys");
    // RFC 7517 §5: a JWK Set of public keys only; jwkToPublic keeps kid, alg and use.
    const publicJwks = { keys: await Promise.all(keys.map((key) => jwkToPublic(key.jwk))) };

    const signingKey = await keyObject(first, 0);
    let verifyKeys: KeySet | undefined;
    try {
      if (!signingKey.isPrivate()) {
        throw new KeyConfigError(`the first key (kid=${first.kid}) signs, so it must be a private key`);
      }
      // Built from the public halves only, so the set never holds a private key.
      verifyKeys = await KeySet.fromJwks(publicJwks);
      await this.#selfTest(signingKey, verifyKeys, first);
    } catch (err) {
      signingKey.dispose();
      verifyKeys?.dispose();
      throw err;
    }
    this.#signing = { key: signingKey, kid: first.kid, alg: first.alg };
    this.#verifyKeys = verifyKeys;
    this.#publicJwks = publicJwks;
    // RFC 8725 §3.1: the verifier's allow-list is the algorithms of our own keys, never the token's.
    this.#allowedAlgs = [...new Set(keys.map((key) => key.alg))];
    if (generatedAlg !== undefined) this.#logger.log(`ephemeral signing key kid=${first.kid}`);
    this.#logger.log(`signing key kid=${first.kid} alg=${first.alg}; publishing ${keys.length} key(s)`);
  }

  /** Releases both key objects at shutdown: the signing key's secret is wiped (Nest calls this on `app.close()`). */
  onApplicationShutdown(): void {
    this.#signing?.key.dispose();
    this.#verifyKeys?.dispose();
    this.#signing = undefined;
    this.#verifyKeys = undefined;
  }

  /** The `kid` of the key that signs new tokens. */
  get signingKid(): string {
    return this.#loaded().kid;
  }

  /** The public JWK Set to serve at the `jwks_uri` (RFC 7517 §5, RFC 8414 §2). */
  publicJwks(): JwkSetObject {
    return this.#publicJwks;
  }

  /** The published keys as a key set object, for `jwtVerifyWithJwks` (RFC 7517 §5). Public keys only. */
  verifyKeys(): KeySet {
    if (this.#verifyKeys === undefined) throw new KeyConfigError("the signing keys are not loaded");
    return this.#verifyKeys;
  }

  /** The JWS `alg` names of the configured keys: the verify allow-list (RFC 8725 §3.1). */
  allowedAlgs(): readonly string[] {
    return this.#allowedAlgs;
  }

  /**
   * Signs a JWT Claims Set with the first key (RFC 7519 §7.1). The header gets the key's `alg`
   * and `kid` (RFC 7515 §4.1.1, §4.1.4) and `typ: "JWT"` (RFC 7519 §5.1). The private key never
   * leaves this service.
   */
  async signJwt(claims: JsonObject): Promise<string> {
    const { key, alg } = this.#loaded();
    return jwtSign(claims, key, { alg });
  }

  toJSON(): object {
    return { signingKid: this.#signing?.kid, publishedKeys: this.#publicJwks.keys.length };
  }

  [inspect.custom](): string {
    return `KeyService ${JSON.stringify(this.toJSON())}`;
  }

  /**
   * Signs a JWT with the first key and verifies it against the published JWK Set, as the guard
   * does (RFC 7519 §7.1, §7.2). It fails at boot for a key that parses but can't serve: a non-JWS
   * `alg` such as `ECDH-ES`, `use: "enc"` (RFC 7517 §4.2), or `key_ops` without `verify` on the
   * published half (RFC 7517 §4.3). The error names the key by index and `kid` only.
   */
  async #selfTest(signingKey: Key, verifyKeys: KeySet, signing: ConfiguredKey): Promise<void> {
    const iat = Math.floor(Date.now() / 1000);
    const claims = { iss: this.#issuer, sub: "key-self-test", aud: this.#audience, iat, exp: iat + 60 };
    try {
      const token = await jwtSign(claims, signingKey, { alg: signing.alg });
      await jwtVerifyWithJwks(token, verifyKeys, { allowedAlgs: [signing.alg], issuers: [this.#issuer], audiences: [this.#audience] });
    } catch {
      throw new KeyConfigError(`signing key 0 (kid=${signing.kid}) failed the sign-and-verify self-test`);
    }
  }

  #loaded(): SigningKey {
    if (this.#signing === undefined) throw new KeyConfigError("the signing keys are not loaded");
    return this.#signing;
  }

  async #readSource(): Promise<string | undefined> {
    if (this.#source.json !== undefined) return this.#source.json;
    if (this.#source.file === undefined) return undefined;
    try {
      return await readFile(this.#source.file, "utf8");
    } catch (err) {
      // The path is configuration, not a secret; the file content is never quoted.
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      throw new KeyConfigError(`POLYJOSE_SIGNING_JWKS_FILE could not be read (${code ?? errorName(err)})`);
    }
  }
}

/**
 * A new key for `alg`, for this process only: an ES256 key (RFC 7518 §3.4) or an ML-DSA-65 `AKP`
 * key (RFC 9964 §3, §4). Its `kid` is its JWK Thumbprint (RFC 7638 §3; for AKP, over `alg`, `kty`
 * and `pub`, RFC 9964 §6).
 */
async function generatedKey(alg: string, generate: (alg: string) => Promise<JwkObject>): Promise<ConfiguredKey> {
  const jwk = await generate(alg);
  const kid = await jwkThumbprint(jwk);
  return { jwk: { ...jwk, alg, use: "sig", kid }, kid, alg };
}

/** The key object of `key`, bound to its `alg` (RFC 8725 §3.1). Errors name the key by index and `kid` only. */
async function keyObject(key: ConfiguredKey, index: number): Promise<Key> {
  try {
    return await Key.fromJwk(key.jwk, key.alg);
  } catch (err) {
    const code = err instanceof PolyjoseError ? err.code : errorName(err);
    throw new KeyConfigError(`signing key ${index} (kid=${key.kid}) can't be used with alg=${key.alg} (${code})`);
  }
}

/**
 * Parses a private JWK Set (RFC 7517 §5). Each key needs a unique `kid` (RFC 7517 §4.5) and an
 * `alg` (§4.4), and must not be symmetric: every key is published. Errors name the key by its
 * position and `kid` only; neither JSON.parse's message (it can quote the input) nor a key
 * member is ever shown.
 */
async function parseKeySet(text: string): Promise<ConfiguredKey[]> {
  let set: unknown;
  try {
    set = JSON.parse(text);
  } catch {
    throw new KeyConfigError("the signing JWK Set is not valid JSON");
  }
  const members = isObject(set) && Array.isArray(set.keys) ? set.keys : undefined;
  if (members === undefined) throw new KeyConfigError('the signing JWK Set has no "keys" array');
  if (members.length === 0) throw new KeyConfigError("the signing JWK Set has no keys");
  const keys: ConfiguredKey[] = [];
  for (const [index, member] of members.entries()) {
    if (!isObject(member)) throw new KeyConfigError(`signing key ${index} is not a JSON object`);
    const { kid, alg, kty } = member;
    if (typeof kid !== "string" || kid === "") throw new KeyConfigError(`signing key ${index} has no "kid"`);
    if (typeof alg !== "string" || alg === "") throw new KeyConfigError(`signing key ${index} (kid=${kid}) has no "alg"`);
    if (kty === "oct") throw new KeyConfigError(`signing key ${index} (kid=${kid}) is symmetric; a JWK Set is public`);
    if (keys.some((key) => key.kid === kid)) throw new KeyConfigError(`signing key ${index}: duplicate kid=${kid}`);
    let jwk: JwkObject;
    try {
      jwk = await jwkParse(JSON.stringify(member));
    } catch (err) {
      const code = err instanceof PolyjoseError ? err.code : errorName(err);
      throw new KeyConfigError(`signing key ${index} (kid=${kid}) is not a valid JWK (${code})`);
    }
    keys.push({ jwk, kid, alg });
  }
  return keys;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorName(err: unknown): string {
  return err instanceof Error ? err.name : typeof err;
}

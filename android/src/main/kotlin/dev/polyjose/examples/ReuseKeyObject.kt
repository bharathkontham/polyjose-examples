// How do I parse a key once and reuse it for many tokens?
//
// Every function that takes JWK text parses and checks the key on each call. A key object does
// that once: `Key.fromJwk` parses a JWK (RFC 7517 §4) and `KeySet.fromJwks` a JWK Set (RFC 7517
// §5), and you pass the object to the `…WithKey` and `…WithKeySet` functions instead of the text.
// They take the same options and allow-lists and fail with the same codes as the JWK-text
// functions.
//
// - Binding. `Key.fromJwk(jwk, alg)` with an `alg` binds the key to that one algorithm: a JWK
//   with another `alg`, or a key its family can't serve, is refused with `KeyAlgorithmMismatch`
//   (RFC 7517 §4.4; RFC 8725 §3.1). Verify still takes its allow-list: a key never adds an
//   algorithm to it.
// - Public data only. A key object returns `alg()`, `kty()`, `crv()`, `kid()`, `isPrivate()`,
//   `publicJwk()` and `thumbprint()`. It never returns private key material, and printing it
//   shows none.
// - Release. `close()` wipes the key as soon as no call is using it; a second `close()` does
//   nothing, and every later use fails with `InvalidKey`. `Key` and `KeySet` are `AutoCloseable`,
//   so `use {}` closes them for you, also when the block throws (`withKey` below). A key object
//   you never close is wiped only when the garbage collector frees it, at a time no one knows:
//   close it to wipe the secret when you are done.
// - Threads. A key object may be used from several threads at once.
//
// Building a key object does what importing the JWK does, so a private ML-DSA key needs the
// large stack of SignVerifyMlDsa.kt for `Key.fromJwk` too.
package dev.polyjose.examples

import dev.polyjose.JwsSignOptions
import dev.polyjose.JwsVerified
import dev.polyjose.JwsVerifyOptions
import dev.polyjose.JwtSignOptions
import dev.polyjose.JwtVerified
import dev.polyjose.JwtVerifyOptions
import dev.polyjose.Key
import dev.polyjose.KeySet
import dev.polyjose.jwsSignCompactWithKey
import dev.polyjose.jwsVerifyCompactWithKey
import dev.polyjose.jwtSignWithKey
import dev.polyjose.jwtVerifyWithKey
import dev.polyjose.jwtVerifyWithKeySet
import org.json.JSONObject

object ReuseKeyObject {
    /**
     * Parses [jwk] once and binds the key to [alg] (RFC 7517 §4; RFC 8725 §3.1). Close it when
     * you are done, or use [withKey], which does that for you.
     */
    fun importKey(jwk: String, alg: String): Key = Key.fromJwk(jwk, alg)

    /**
     * Runs [body] with a key object made from [jwk], and closes the key when [body] returns or
     * throws, so its secret is wiped then and not later.
     */
    fun <T> withKey(jwk: String, alg: String, body: (Key) -> T): T = importKey(jwk, alg).use(body)

    /**
     * Parses a JWK Set once (RFC 7517 §5). Members polyjose can't use are skipped, as
     * `jwtVerifyWithJwks` skips them. Close it when you are done (`use {}`).
     */
    fun importKeySet(jwks: String): KeySet = KeySet.fromJwks(jwks)

    /**
     * Signs each payload with the same key object as a compact JWS (RFC 7515 §5.1, §7.1): the key
     * is parsed once, not once per token.
     */
    fun signMany(payloads: List<ByteArray>, key: Key, alg: String): List<String> {
        val options = JwsSignOptions(protectedHeader = JSONObject().put("alg", alg).toString())
        return payloads.map { jwsSignCompactWithKey(it, key, options) }
    }

    /** Verifies a compact JWS with a key object (RFC 7515 §5.2), accepting only [alg]. */
    fun verifyCompact(token: String, key: Key, alg: String): JwsVerified =
        jwsVerifyCompactWithKey(token, key, JwsVerifyOptions(allowedAlgs = listOf(alg)))

    /**
     * Issues a JWT with a key object (RFC 7519 §7.1) over [claimsJson], a JSON object. The header
     * gets the key's `kid` when it has one (RFC 7515 §4.1.4).
     */
    fun issueToken(claimsJson: String, key: Key, alg: String): String =
        jwtSignWithKey(claimsJson, key, JwtSignOptions(alg = alg))

    /**
     * Validates a JWT with a key object (RFC 7519 §7.2), accepting only [alg], the issuer [issuer]
     * and tokens meant for [audience].
     */
    fun validateToken(token: String, key: Key, alg: String, issuer: String, audience: String): JwtVerified =
        jwtVerifyWithKey(token, key, JwtVerifyOptions(allowedAlgs = listOf(alg), issuers = listOf(issuer), audiences = listOf(audience)))

    /**
     * Validates a JWT against a key set parsed once (RFC 7517 §5), as a resource server does with
     * its identity provider's keys between two refreshes. The token's `kid` picks the key; the
     * result reports that `kid` and the key's position in the set (`keyIndex`).
     */
    fun validateWithKeySet(token: String, keySet: KeySet, allowedAlgs: List<String>, issuer: String, audience: String): JwtVerified =
        jwtVerifyWithKeySet(token, keySet, JwtVerifyOptions(allowedAlgs = allowedAlgs, issuers = listOf(issuer), audiences = listOf(audience)))
}

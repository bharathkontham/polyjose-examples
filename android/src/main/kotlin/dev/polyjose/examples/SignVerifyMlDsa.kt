// How do I sign and verify with ML-DSA (post-quantum)?
//
// ML-DSA (FIPS 204) is a post-quantum signature algorithm; RFC 9964 brings it to JOSE as three
// algorithms, one per parameter set: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. They are three
// algorithms, not one: an allow-list must name the one you accept (RFC 8725 §3.1), and a key's
// `alg` binds it to one parameter set (RFC 9964 §3). Keys are `AKP` JWKs (RFC 9964 §3, §4):
// `kty: "AKP"`, `alg`, the public key `pub`, and in a private key the 32-byte seed `priv`, which
// is secret: never log it, and call `jwkToPublic` before you publish or send a key.
//
// Before you rely on it:
// - polyjose's ML-DSA comes from the RustCrypto `ml-dsa` crate, which has NO INDEPENDENT SECURITY
//   AUDIT (polyjose's SECURITY.md and AUDITS.md). Weigh that before you use it in production.
// - Tokens are large. Signatures are 2420, 3309 and 4627 bytes and public keys 1312, 1952 and
//   2592 bytes for ML-DSA-44, -65 and -87, against 64 bytes for an ES256 signature; base64url
//   adds a third. Check what your headers, cookies and URLs can carry.
// - ML-DSA needs a large thread stack: polyjose's SECURITY.md gives about 345 KiB of free stack
//   for ML-DSA-87 key generation and private-key import in a release build, and about 540 KiB in
//   a debug build. A thread's default stack depends on the runtime and on whoever made the thread
//   (an executor, a coroutine dispatcher, a library), so every call below runs on a `Thread` with
//   an explicit 1 MiB stack ([SignVerifyMlDsa.onLargeStack]). Parse untrusted JWK input on such a
//   thread too: a JWK with a `priv` is expanded before a mismatch with `pub` rejects it.
//
// Signing is hedged: each signature draws fresh randomness from the OS random number generator,
// so two signatures of the same input differ. ML-DSA keys have no PEM form in polyjose, and there
// are no platform-held ML-DSA keys (no Android Keystore or StrongBox ML-DSA key in polyjose).
//
// Every call blocks its caller: call these functions off the main thread.
package dev.polyjose.examples

import dev.polyjose.JwsSignOptions
import dev.polyjose.JwsVerified
import dev.polyjose.JwsVerifyOptions
import dev.polyjose.JwtSignOptions
import dev.polyjose.JwtVerified
import dev.polyjose.JwtVerifyOptions
import dev.polyjose.jwkGenerateForAlg
import dev.polyjose.jwkToPublic
import dev.polyjose.jwsSignCompact
import dev.polyjose.jwsVerifyCompact
import dev.polyjose.jwtSign
import dev.polyjose.jwtVerify
import dev.polyjose.jwtVerifyWithJwks
import org.json.JSONObject

object SignVerifyMlDsa {
    /**
     * The stack of the thread every ML-DSA call runs on: 1 MiB, which covers the about 540 KiB
     * polyjose's SECURITY.md gives for a debug build (about 345 KiB in a release build).
     */
    const val STACK_SIZE = 1L shl 20

    /**
     * Runs [body] on a new `Thread` with a [STACK_SIZE] stack, waits for it, and returns its
     * result or rethrows its exception (a refused token's `PolyjoseException` included). Call it
     * from a background thread, never the main thread: it blocks the caller until [body] returns.
     */
    fun <T> onLargeStack(body: () -> T): T {
        var result: Result<T>? = null
        val thread = Thread(null, { result = runCatching(body) }, "polyjose-ml-dsa", STACK_SIZE)
        thread.start()
        thread.join() // everything the thread wrote is visible after join
        return result!!.getOrThrow()
    }

    /**
     * An ML-DSA key pair as AKP JWK JSON text (RFC 9964 §3, §4): [privateJwk] holds the secret
     * seed `priv` (never log it; this class has no `toString` that shows it), [publicJwk] only
     * `pub`.
     */
    class KeyPair(val privateJwk: String, val publicJwk: String)

    /**
     * A new ML-DSA key for [alg] (`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`). The seed comes from
     * the OS random number generator.
     */
    fun generateKey(alg: String): KeyPair = onLargeStack {
        val privateJwk = jwkGenerateForAlg(alg)
        KeyPair(privateJwk, jwkToPublic(privateJwk))
    }

    /**
     * Signs [payload] as a compact JWS (RFC 7515 §7.1; RFC 9964 §5). [alg] must be the key's own
     * parameter set: an ML-DSA-65 key can't sign ML-DSA-87 (`KeyAlgorithmMismatch`).
     */
    fun signCompact(payload: ByteArray, privateJwk: String, alg: String): String = onLargeStack {
        jwsSignCompact(payload, privateJwk, JwsSignOptions(protectedHeader = JSONObject().put("alg", alg).toString()))
    }

    /**
     * Verifies a compact JWS (RFC 7515 §5.2), accepting only the algorithms in [allowedAlgs]. A
     * token whose `alg` is not in the list fails with `AlgorithmNotAllowed`, before the key is
     * used (RFC 8725 §3.1).
     */
    fun verifyCompact(token: String, publicJwk: String, allowedAlgs: List<String>): JwsVerified = onLargeStack {
        jwsVerifyCompact(token, publicJwk, JwsVerifyOptions(allowedAlgs = allowedAlgs))
    }

    /**
     * Issues a JWT signed with ML-DSA (RFC 7519 §7.1; RFC 9964 §5) over [claimsJson], a JSON
     * object. The header gets the key's `kid` when it has one (RFC 7515 §4.1.4).
     */
    fun issueToken(claimsJson: String, privateJwk: String, alg: String): String = onLargeStack {
        jwtSign(claimsJson, privateJwk, JwtSignOptions(alg = alg))
    }

    /**
     * Validates an ML-DSA JWT with one key (RFC 7519 §7.2), accepting only [alg], the issuer
     * [issuer] and tokens meant for [audience].
     */
    fun validateToken(token: String, publicJwk: String, alg: String, issuer: String, audience: String): JwtVerified =
        onLargeStack {
            jwtVerify(token, publicJwk, JwtVerifyOptions(allowedAlgs = listOf(alg), issuers = listOf(issuer), audiences = listOf(audience)))
        }

    /**
     * Validates a JWT against a JWK Set (RFC 7517 §5) that holds AKP keys beside RSA, EC or OKP
     * keys, as during a move to post-quantum signatures: the token's `kid` picks the key, and
     * [allowedAlgs] still decides which algorithms are accepted, for example
     * `listOf("ES256", "ML-DSA-65")` while both kinds of token are in use.
     */
    fun validateWithJwks(token: String, jwks: String, allowedAlgs: List<String>, issuer: String, audience: String): JwtVerified =
        onLargeStack {
            jwtVerifyWithJwks(token, jwks, JwtVerifyOptions(allowedAlgs = allowedAlgs, issuers = listOf(issuer), audiences = listOf(audience)))
        }
}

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
//   a debug build. That is more than a secondary `Thread` has by default (512 KiB), and a Swift
//   concurrency task can't choose the stack of the thread it runs on, so every call below runs on
//   a `Thread` with an explicit 1 MiB stack (`onLargeStack`). Parse untrusted JWK input on such a thread too: a JWK with a `priv` is
//   expanded before a mismatch with `pub` rejects it.
//
// Signing is hedged: each signature draws fresh randomness from the OS random number generator,
// so two signatures of the same input differ. ML-DSA keys have no PEM form in polyjose, and there
// are no platform-held ML-DSA keys (no Keychain or Secure Enclave ML-DSA key in polyjose).
import Foundation
import Polyjose

enum SignVerifyMlDsa {
    /// The stack of the thread every ML-DSA call runs on: 1 MiB, which covers the about 540 KiB
    /// polyjose's SECURITY.md gives for a debug build (about 345 KiB in a release build).
    static let stackSize = 1 << 20

    /// Runs `body` on a new `Thread` with a `stackSize` stack, waits for it and returns its result
    /// or rethrows its error. Call it from a background thread or task, never from the main
    /// thread: it blocks the caller until `body` returns.
    static func onLargeStack<T: Sendable>(_ body: @escaping @Sendable () throws -> T) throws -> T {
        let box = ResultBox<T>()
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            box.result = Result { try body() }
            done.signal()
        }
        thread.name = "polyjose-ml-dsa"
        thread.stackSize = stackSize
        thread.start()
        done.wait()
        return try box.result!.get()
    }

    /// A new ML-DSA key for `alg` (`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), as AKP JWK JSON text
    /// (RFC 9964 §3, §4): `privateJwk` holds the secret seed `priv`, `publicJwk` only `pub`. The
    /// seed comes from the OS random number generator.
    static func generateKey(alg: String) throws -> (privateJwk: String, publicJwk: String) {
        try onLargeStack {
            let privateJwk = try jwkGenerateForAlg(alg: alg)
            return (privateJwk, try jwkToPublic(jwk: privateJwk))
        }
    }

    /// Signs `payload` as a compact JWS (RFC 7515 §7.1; RFC 9964 §5). `alg` must be the key's own
    /// parameter set: an ML-DSA-65 key can't sign ML-DSA-87 (`KeyAlgorithmMismatch`).
    static func signCompact(_ payload: Data, privateJwk: String, alg: String) throws -> String {
        try onLargeStack {
            try jwsSignCompact(payload: payload, key: privateJwk, options: JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#))
        }
    }

    /// Verifies a compact JWS (RFC 7515 §5.2), accepting only the algorithms in `allowedAlgs`.
    /// A token whose `alg` is not in the list fails with `AlgorithmNotAllowed`, before the key is
    /// used (RFC 8725 §3.1).
    static func verifyCompact(_ token: String, publicJwk: String, allowedAlgs: [String]) throws -> JwsVerified {
        try onLargeStack {
            try jwsVerifyCompact(token: token, key: publicJwk, options: JwsVerifyOptions(allowedAlgs: allowedAlgs))
        }
    }

    /// Issues a JWT signed with ML-DSA (RFC 7519 §7.1; RFC 9964 §5). The header gets the key's
    /// `kid` when it has one (RFC 7515 §4.1.4).
    static func issueToken(_ claims: [String: Any], privateJwk: String, alg: String) throws -> String {
        let claimsJson = String(decoding: try JSONSerialization.data(withJSONObject: claims), as: UTF8.self)
        return try onLargeStack {
            try jwtSign(claims: claimsJson, key: privateJwk, options: JwtSignOptions(alg: alg))
        }
    }

    /// Validates an ML-DSA JWT with one key (RFC 7519 §7.2), accepting only `alg`, the issuer
    /// `issuer` and tokens meant for `audience`.
    static func validateToken(_ token: String, publicJwk: String, alg: String, issuer: String, audience: String) throws -> JwtVerified {
        try onLargeStack {
            try jwtVerify(
                token: token,
                key: publicJwk,
                options: JwtVerifyOptions(allowedAlgs: [alg], issuers: [issuer], audiences: [audience]))
        }
    }

    /// Validates a JWT against a JWK Set (RFC 7517 §5) that holds AKP keys beside RSA, EC or OKP
    /// keys, as during a move to post-quantum signatures: the token's `kid` picks the key, and
    /// `allowedAlgs` still decides which algorithms are accepted, for example
    /// `["ES256", "ML-DSA-65"]` while both kinds of token are in use.
    static func validateWithJwks(_ token: String, jwks: String, allowedAlgs: [String], issuer: String, audience: String) throws -> JwtVerified {
        try onLargeStack {
            try jwtVerifyWithJwks(
                token: token,
                jwks: jwks,
                options: JwtVerifyOptions(allowedAlgs: allowedAlgs, issuers: [issuer], audiences: [audience]))
        }
    }
}

/// The result of `onLargeStack`'s thread. Written once by that thread before it signals, read by
/// the caller after the wait, so the semaphore orders the two accesses.
private final class ResultBox<T>: @unchecked Sendable {
    var result: Result<T, any Error>?
}

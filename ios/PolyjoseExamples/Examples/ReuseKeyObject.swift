// How do I parse a key once and reuse it for many tokens?
//
// Every function that takes JWK text parses and checks the key on each call. A key object does
// that once: `Key.fromJwk` parses a JWK (RFC 7517 §4) and `KeySet.fromJwks` a JWK Set (RFC 7517
// §5), and you pass the object to the `…WithKey` and `…WithKeySet` functions instead of the text.
// They take the same options and allow-lists and fail with the same codes as the JWK-text
// functions.
//
// - Binding. `Key.fromJwk(jwk:alg:)` with an `alg` binds the key to that one algorithm: a JWK
//   with another `alg`, or a key its family can't serve, is refused with `KeyAlgorithmMismatch`
//   (RFC 7517 §4.4; RFC 8725 §3.1). Verify still takes its allow-list: a key never adds an
//   algorithm to it.
// - Public data only. A key object returns `alg()`, `kty()`, `crv()`, `kid()`, `isPrivate()`,
//   `publicJwk()` and `thumbprint(hash:)`. It never returns private key material, and printing
//   it shows none.
// - Release. `close()` wipes the key as soon as no call is using it; a second `close()` does
//   nothing, and every later use fails with `InvalidKey`. Without `close()` the key is freed when
//   its last reference goes, so close a key you are done with, for example with `defer`, to wipe
//   the secret at a time you choose (`withKey` below).
// - Threads. A key object may be used from several threads at once.
//
// Building a key object does what importing the JWK does, so a private ML-DSA key needs the
// large stack of SignVerifyMlDsa.swift for `Key.fromJwk` too.
import Foundation
import Polyjose

enum ReuseKeyObject {
    /// Parses `jwk` once and binds the key to `alg` (RFC 7517 §4; RFC 8725 §3.1). Close it when
    /// you are done; `withKey` does that for you.
    static func importKey(_ jwk: String, alg: String) throws -> Key {
        try Key.fromJwk(jwk: jwk, alg: alg)
    }

    /// Runs `body` with a key object made from `jwk`, and closes the key when `body` returns or
    /// throws, so its secret is wiped then and not later.
    static func withKey<T>(_ jwk: String, alg: String, _ body: (Key) throws -> T) throws -> T {
        let key = try importKey(jwk, alg: alg)
        defer { key.close() }
        return try body(key)
    }

    /// Parses a JWK Set once (RFC 7517 §5). Members polyjose can't use are skipped, as
    /// `jwtVerifyWithJwks` skips them. Close it when you are done.
    static func importKeySet(_ jwks: String) throws -> KeySet {
        try KeySet.fromJwks(jwks: jwks)
    }

    /// Signs each payload with the same key object as a compact JWS (RFC 7515 §5.1, §7.1): the key
    /// is parsed once, not once per token.
    static func signMany(_ payloads: [Data], key: Key, alg: String) throws -> [String] {
        let options = JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#)
        return try payloads.map { try jwsSignCompactWithKey(payload: $0, key: key, options: options) }
    }

    /// Verifies a compact JWS with a key object (RFC 7515 §5.2), accepting only `alg`.
    static func verifyCompact(_ token: String, key: Key, alg: String) throws -> JwsVerified {
        try jwsVerifyCompactWithKey(token: token, key: key, options: JwsVerifyOptions(allowedAlgs: [alg]))
    }

    /// Issues a JWT with a key object (RFC 7519 §7.1). The header gets the key's `kid` when it
    /// has one (RFC 7515 §4.1.4).
    static func issueToken(_ claims: [String: Any], key: Key, alg: String) throws -> String {
        let claimsJson = String(decoding: try JSONSerialization.data(withJSONObject: claims), as: UTF8.self)
        return try jwtSignWithKey(claims: claimsJson, key: key, options: JwtSignOptions(alg: alg))
    }

    /// Validates a JWT with a key object (RFC 7519 §7.2), accepting only `alg`, the issuer
    /// `issuer` and tokens meant for `audience`.
    static func validateToken(_ token: String, key: Key, alg: String, issuer: String, audience: String) throws -> JwtVerified {
        try jwtVerifyWithKey(
            token: token, key: key, options: JwtVerifyOptions(allowedAlgs: [alg], issuers: [issuer], audiences: [audience]))
    }

    /// Validates a JWT against a key set parsed once (RFC 7517 §5), as a resource server does with
    /// its identity provider's keys between two refreshes. The token's `kid` picks the key; the
    /// result reports that `kid` and the key's position in the set (`keyIndex`).
    static func validateWithKeySet(_ token: String, keySet: KeySet, allowedAlgs: [String], issuer: String, audience: String) throws -> JwtVerified {
        try jwtVerifyWithKeySet(
            token: token, keySet: keySet, options: JwtVerifyOptions(allowedAlgs: allowedAlgs, issuers: [issuer], audiences: [audience]))
    }
}

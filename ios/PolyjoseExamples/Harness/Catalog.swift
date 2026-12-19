// Every check of CATALOG.md (at the root of this repository), in its order, through the example
// files. The ids and the order are the same on every platform.
import Foundation
import Polyjose

enum Catalog {
    static let jwsAlgs = ["HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"]
    static let payload = utf8("polyjose example payload")
    static let issuer = "https://issuer.example"
    static let audience = "https://api.example"

    /// Claims with `iss`, `aud`, `sub` and an `exp` five minutes from now.
    static func claims(exp: Int64 = nowSeconds() + 300) -> [String: Any] {
        ["iss": issuer, "aud": audience, "sub": "user-123", "exp": exp]
    }

    /// Fails unless the verified `claims` (JSON text) have the `iss`, `aud`, `sub` and `exp` of
    /// `sent`.
    static func expectClaims(_ claims: String, _ sent: [String: Any]) throws {
        let received = try jsonObject(claims)
        for name in ["iss", "aud", "sub"] {
            try expectSame(stringMember(received, name), stringMember(sent, name), "claim \(name)")
        }
        try expectSame((received["exp"] as? NSNumber)?.int64Value, sent["exp"] as? Int64, "claim exp")
    }

    /// An ES256 key pair and a compact JWS it signed.
    static func es256Token() throws -> (keys: SignVerifyJws.KeyPair, token: String) {
        let keys = try SignVerifyJws.signingKeyPair(alg: "ES256")
        return (keys, try SignVerifyJws.signCompact(payload, signKey: keys.signKey, alg: "ES256"))
    }

    /// Every check, in catalog order. `run` names this run in the platform-key checks' tags.
    static func checks(run: String) -> [Check] {
        var checks: [Check] = []
        func check(_ id: String, skip: @escaping @Sendable () -> String? = { nil }, _ run: @escaping @Sendable () throws -> Void) {
            checks.append(Check(id: id, skip: skip, run: run))
        }

        // JWS: sign and verify (SignVerifyJws.swift)
        for alg in jwsAlgs {
            check("jws/sign-verify/\(alg.lowercased())") {
                let keys = try SignVerifyJws.signingKeyPair(alg: alg)
                let token = try SignVerifyJws.signCompact(payload, signKey: keys.signKey, alg: alg)
                let verified = try SignVerifyJws.verifyCompact(token, verifyKey: keys.verifyKey, alg: alg)
                try expectEqual(verified.alg, alg, "verified alg")
                try expectSame(verified.payload, payload, "payload")
            }
        }

        check("jws/json/general-two-signers") {
            let es = try SignVerifyJws.signingKeyPair(alg: "ES256")
            let ed = try SignVerifyJws.signingKeyPair(alg: "EdDSA")
            let jws = try SignVerifyJws.signGeneral(payload, signers: [(es.signKey, "ES256"), (ed.signKey, "EdDSA")])
            let byEs = try SignVerifyJws.verifyJson(jws, verifyKey: es.verifyKey, alg: "ES256")
            let byEd = try SignVerifyJws.verifyJson(jws, verifyKey: ed.verifyKey, alg: "EdDSA")
            try expectEqual(byEs.signatureIndex, 0, "ES256 signatureIndex")
            try expectEqual(byEd.signatureIndex, 1, "EdDSA signatureIndex")
            try expectSame(byEs.payload, payload, "payload (ES256)")
            try expectSame(byEd.payload, payload, "payload (EdDSA)")
        }

        // JWS: rejections (VerifyAllowList.swift)
        check("jws/verify/rejects-alg-not-allowed") {
            let (keys, token) = try es256Token()
            try expectCode(VerifyAllowList.jwsRejection(token, verifyKey: keys.verifyKey, allowedAlgs: ["ES384"]), "AlgorithmNotAllowed")
        }

        check("jws/verify/rejects-none") {
            // An Unsecured JWS (RFC 7515 Appendix A.5): header {"alg":"none"}, empty signature.
            let token = base64urlEncode(data: utf8(#"{"alg":"none"}"#)) + "." + base64urlEncode(data: payload) + "."
            let keys = try SignVerifyJws.signingKeyPair(alg: "ES256")
            for allowed in [["ES256"], ["none"], ["ES256", "none"]] {
                try expectCode(VerifyAllowList.jwsRejection(token, verifyKey: keys.verifyKey, allowedAlgs: allowed), "AlgorithmNotAllowed")
            }
        }

        check("jws/verify/rejects-tampered-payload") {
            let (keys, token) = try es256Token()
            try expectCode(VerifyAllowList.jwsRejection(tamper(token, 1), verifyKey: keys.verifyKey, allowedAlgs: ["ES256"]), "InvalidSignature")
        }

        check("jws/verify/rejects-wrong-key") {
            let (_, token) = try es256Token()
            let other = try SignVerifyJws.signingKeyPair(alg: "ES256")
            try expectCode(VerifyAllowList.jwsRejection(token, verifyKey: other.verifyKey, allowedAlgs: ["ES256"]), "InvalidSignature")
        }

        check("jws/verify/rejects-key-family-mismatch") {
            let hs = try SignVerifyJws.signingKeyPair(alg: "HS256")
            let token = try SignVerifyJws.signCompact(payload, signKey: hs.signKey, alg: "HS256")
            let ecPublic = try jwkToPublic(jwk: jwkGenerateEc(crv: "P-256"))
            try expectCode(VerifyAllowList.jwsRejection(token, verifyKey: ecPublic, allowedAlgs: ["HS256"]), "KeyAlgorithmMismatch")
        }

        // JWT: issue and validate (SignVerifyJwt.swift)
        for alg in jwsAlgs {
            check("jwt/sign-verify/\(alg.lowercased())") {
                let keys = try SignVerifyJws.signingKeyPair(alg: alg)
                let sent = claims()
                let token = try SignVerifyJwt.issueToken(sent, signKey: keys.signKey, alg: alg)
                let verified = try SignVerifyJwt.validateToken(
                    token, verifyKey: keys.verifyKey, alg: alg, issuer: issuer, audience: audience)
                try expectEqual(verified.alg, alg, "verified alg")
                let received = try jsonObject(verified.claims)
                for name in ["iss", "aud", "sub"] {
                    try expectSame(stringMember(received, name), stringMember(sent, name), "claim \(name)")
                }
                try expectSame((received["exp"] as? NSNumber)?.int64Value, sent["exp"] as? Int64, "claim exp")
            }
        }

        // JWT: rejections (VerifyAllowList.swift)
        check("jwt/verify/rejects-expired") {
            let keys = try SignVerifyJws.signingKeyPair(alg: "ES256")
            let exp = nowSeconds() - 3600
            let token = try SignVerifyJwt.issueToken(claims(exp: exp), signKey: keys.signKey, alg: "ES256")
            let options = JwtVerifyOptions(
                allowedAlgs: ["ES256"], now: exp + 1, issuers: [issuer], audiences: [audience], leeway: 0)
            try expectCode(VerifyAllowList.jwtRejection(token, verifyKey: keys.verifyKey, options: options), "TokenExpired")
        }

        check("jwt/verify/rejects-wrong-audience") {
            let keys = try SignVerifyJws.signingKeyPair(alg: "ES256")
            let token = try SignVerifyJwt.issueToken(claims(), signKey: keys.signKey, alg: "ES256")
            let options = JwtVerifyOptions(allowedAlgs: ["ES256"], issuers: [issuer], audiences: ["https://other-api.example"])
            try expectCode(VerifyAllowList.jwtRejection(token, verifyKey: keys.verifyKey, options: options), "InvalidClaim")
        }

        check("jwt/verify/rejects-alg-not-allowed") {
            let keys = try SignVerifyJws.signingKeyPair(alg: "ES256")
            let token = try SignVerifyJwt.issueToken(claims(), signKey: keys.signKey, alg: "ES256")
            let options = JwtVerifyOptions(allowedAlgs: ["ES384"], issuers: [issuer], audiences: [audience])
            try expectCode(VerifyAllowList.jwtRejection(token, verifyKey: keys.verifyKey, options: options), "AlgorithmNotAllowed")
        }

        check("jwt/verify-with-jwks/selects-by-kid") {
            let first = try jwkGenerateForAlg(alg: "ES256")
            let second = try jwkGenerateForAlg(alg: "ES256")
            let jwks = try KeysJwks.publicJwks([("key-1", first), ("key-2", second)])
            let token = try SignVerifyJwt.issueToken(claims(), signKey: withKid(second, "key-2"), alg: "ES256")
            let verified = try SignVerifyJwt.validateWithJwks(
                token, jwks: jwks, allowedAlgs: ["ES256"], issuer: issuer, audience: audience)
            try expectEqual(verified.kid, "key-2", "kid")
            try expectEqual(verified.keyIndex, 1, "keyIndex")
        }

        // JWE: encrypt and decrypt (EncryptDecrypt.swift)
        for crv in ["P-256", "P-384", "P-521", "X25519"] {
            check("jwe/ecdh-es-a256kw/\(crv.lowercased())") {
                let keys = try EncryptDecrypt.recipientKeyPair(crv: crv)
                let token = try EncryptDecrypt.encryptTo(payload, recipientPublicKey: keys.publicKey)
                let decrypted = try EncryptDecrypt.decrypt(token, privateKey: keys.privateKey)
                try expectSame(decrypted.plaintext, payload, "plaintext")
                let header = try jsonObject(decrypted.header)
                try expectEqual(stringMember(header, "alg"), EncryptDecrypt.alg, "header alg")
                try expectEqual(stringMember(header, "enc"), EncryptDecrypt.enc, "header enc")
            }
        }

        check("jwe/decrypt/rejects-alg-not-allowed") {
            let keys = try EncryptDecrypt.recipientKeyPair(crv: "P-256")
            let token = try EncryptDecrypt.encryptTo(payload, recipientPublicKey: keys.publicKey)
            try expectCode(VerifyAllowList.rejectionCode {
                _ = try EncryptDecrypt.decrypt(
                    token, privateKey: keys.privateKey, allowedAlgs: ["ECDH-ES+A128KW"], allowedEnc: [EncryptDecrypt.enc])
            }, "AlgorithmNotAllowed")
        }

        check("jwe/decrypt/rejects-wrong-key") {
            let keys = try EncryptDecrypt.recipientKeyPair(crv: "P-256")
            let other = try EncryptDecrypt.recipientKeyPair(crv: "P-256")
            let token = try EncryptDecrypt.encryptTo(payload, recipientPublicKey: keys.publicKey)
            try expectCode(VerifyAllowList.rejectionCode {
                _ = try EncryptDecrypt.decrypt(token, privateKey: other.privateKey)
            }, "DecryptionFailed")
        }

        // Keys and JWK Sets (KeysJwks.swift)
        check("jwk/generate/ec-p-256") {
            let privateJwk = try KeysJwks.generateEcKey(crv: "P-256")
            let key = try jsonObject(privateJwk)
            try expectEqual(stringMember(key, "kty"), "EC", "kty")
            try expectEqual(stringMember(key, "crv"), "P-256", "crv")
            try expect(stringMember(key, "d") != nil, "the private key has no d")
            let pub = try jsonObject(KeysJwks.publicKeyOf(privateJwk))
            try expect(pub["d"] == nil, "the public key still has d")
            try expectSameString(stringMember(pub, "x"), stringMember(key, "x"), "x")
            try expectSameString(stringMember(pub, "y"), stringMember(key, "y"), "y")
        }

        check("jwk/thumbprint/rfc7638") {
            try expectEqual(
                KeysJwks.thumbprint(TestKeys.Rfc7638Section3_1.jwk), TestKeys.Rfc7638Section3_1.thumbprint, "thumbprint")
        }

        check("jwk/pem/round-trip") {
            let key = try KeysJwks.generateEcKey(crv: "P-256")
            let (pem, jwk) = try KeysJwks.pemRoundTrip(key)
            try expect(pem.hasPrefix("-----BEGIN PRIVATE KEY-----\n"), "not a PKCS#8 PEM")
            try expectSameString(stringMember(jsonObject(jwk), "d"), stringMember(jsonObject(key), "d"), "d")
            try expectSameString(KeysJwks.thumbprint(jwk), KeysJwks.thumbprint(key), "thumbprint")
        }

        check("jwks/select/by-kid") {
            let jwks = try KeysJwks.publicJwks([
                ("key-1", KeysJwks.generateEcKey(crv: "P-256")),
                ("key-2", KeysJwks.generateEcKey(crv: "P-256")),
            ])
            let selected = try jsonObject(KeysJwks.selectKey(jwks, selector: JwkSelector(kid: "key-2")))
            let second = (try jsonObject(jwks)["keys"] as? [[String: Any]])?.last ?? [:]
            try expectEqual(stringMember(selected, "kid"), "key-2", "kid")
            try expectSameString(stringMember(selected, "x"), stringMember(second, "x"), "x")
            try expectCode(VerifyAllowList.rejectionCode {
                _ = try KeysJwks.selectKey(jwks, selector: JwkSelector(kid: "key-3"))
            }, "NoMatchingKey")
        }

        // Platform keys (PlatformKeysKeychain.swift, PlatformKeysSecureEnclave.swift). Each key
        // lives under its own tag of this run, `dev.polyjose.examples.check.<run>.<name>`, and is
        // deleted at the end of its check, also when the check fails. No key has `access` flags,
        // so nothing prompts. Every signature is verified again in software with the key's public
        // JWK, and every JWE is encrypted in software to it.
        let tagPrefix = "dev.polyjose.examples.check.\(run)."
        let ecdhAlg = EncryptDecrypt.alg
        let ecdhEnc = EncryptDecrypt.enc

        check("platform-key/keychain/es256-sign") {
            try withKeyTag(tagPrefix + "keychain-es256-sign", delete: PlatformKeysKeychain.delete) { tag in
                let key = try PlatformKeysKeychain.create(tag: tag, algorithm: "ES256")
                try expectEqual(String(describing: PlatformKeysKeychain.whereItLives(key)), "keychain", "protection")
                let token = try PlatformKeysKeychain.signJws(payload, key: key, alg: "ES256")
                let verified = try SignVerifyJws.verifyCompact(token, verifyKey: key.publicJwk(), alg: "ES256")
                try expectEqual(verified.alg, "ES256", "verified alg")
                try expectSame(verified.payload, payload, "payload")
            }
        }

        check("platform-key/keychain/es384-jwt") {
            try withKeyTag(tagPrefix + "keychain-es384-jwt", delete: PlatformKeysKeychain.delete) { tag in
                let key = try PlatformKeysKeychain.create(tag: tag, algorithm: "ES384")
                let sent = claims()
                let token = try PlatformKeysKeychain.signJwt(sent, key: key, alg: "ES384")
                let verified = try SignVerifyJwt.validateToken(
                    token, verifyKey: key.publicJwk(), alg: "ES384", issuer: issuer, audience: audience)
                try expectEqual(verified.alg, "ES384", "verified alg")
                try expectClaims(verified.claims, sent)
            }
        }

        check("platform-key/keychain/ps256-sign") {
            try withKeyTag(tagPrefix + "keychain-ps256-sign", delete: PlatformKeysKeychain.delete) { tag in
                let key = try PlatformKeysKeychain.create(tag: tag, algorithm: "PS256", keySizeInBits: 2048)
                let token = try PlatformKeysKeychain.signJws(payload, key: key, alg: "PS256")
                let verified = try SignVerifyJws.verifyCompact(token, verifyKey: key.publicJwk(), alg: "PS256")
                try expectEqual(verified.alg, "PS256", "verified alg")
                try expectSame(verified.payload, payload, "payload")
            }
        }

        check("platform-key/keychain/ecdh-es-a256kw-p-384") {
            try withKeyTag(tagPrefix + "keychain-ecdh-es-p-384", delete: PlatformKeysKeychain.delete) { tag in
                let key = try PlatformKeysKeychain.create(tag: tag, algorithm: "ECDH-ES", keySizeInBits: 384)
                let publicJwk = try key.publicJwk()
                try expectEqual(stringMember(jsonObject(publicJwk), "crv"), "P-384", "crv")
                let token = try EncryptDecrypt.encryptTo(payload, recipientPublicKey: publicJwk)
                let decrypted = try PlatformKeysKeychain.decrypt(token, key: key, allowedAlgs: [ecdhAlg], allowedEnc: [ecdhEnc])
                try expectSame(decrypted.plaintext, payload, "plaintext")
            }
        }

        check("platform-key/keychain/open-again") {
            try withKeyTag(tagPrefix + "keychain-open-again", delete: PlatformKeysKeychain.delete) { tag in
                let created = try PlatformKeysKeychain.create(tag: tag, algorithm: "ES256")
                let opened = try PlatformKeysKeychain.open(tag: tag, algorithm: "ES256")
                try expectEqual(
                    jwkThumbprint(jwk: opened.publicJwk()), jwkThumbprint(jwk: created.publicJwk()), "thumbprint")
                let token = try PlatformKeysKeychain.signJws(payload, key: opened, alg: "ES256")
                let verified = try SignVerifyJws.verifyCompact(token, verifyKey: created.publicJwk(), alg: "ES256")
                try expectSame(verified.payload, payload, "payload")
            }
        }

        check("platform-key/keychain/delete-then-open") {
            try withKeyTag(tagPrefix + "keychain-delete-then-open", delete: PlatformKeysKeychain.delete) { tag in
                _ = try PlatformKeysKeychain.create(tag: tag, algorithm: "ES256")
                try PlatformKeysKeychain.delete(tag: tag)
                try expectCode(VerifyAllowList.rejectionCode {
                    _ = try PlatformKeysKeychain.open(tag: tag, algorithm: "ES256")
                }, "KeyNotFound")
            }
        }

        // The one skip condition of checks 41-43 (CATALOG.md).
        let noSecureEnclave: @Sendable () -> String? = {
            PlatformKeysSecureEnclave.isAvailable ? nil : "no Secure Enclave on this device"
        }

        check("platform-key/secure-enclave/es256-sign", skip: noSecureEnclave) {
            try withKeyTag(tagPrefix + "secure-enclave-es256-sign", delete: PlatformKeysSecureEnclave.delete) { tag in
                let key = try PlatformKeysSecureEnclave.create(tag: tag, algorithm: "ES256")
                try expectEqual(String(describing: PlatformKeysSecureEnclave.whereItLives(key)), "secureEnclave", "protection")
                let token = try PlatformKeysSecureEnclave.signJws(payload, key: key)
                let verified = try SignVerifyJws.verifyCompact(token, verifyKey: key.publicJwk(), alg: "ES256")
                try expectEqual(verified.alg, "ES256", "verified alg")
                try expectSame(verified.payload, payload, "payload")
            }
        }

        check("platform-key/secure-enclave/es256-jwt", skip: noSecureEnclave) {
            try withKeyTag(tagPrefix + "secure-enclave-es256-jwt", delete: PlatformKeysSecureEnclave.delete) { tag in
                let key = try PlatformKeysSecureEnclave.create(tag: tag, algorithm: "ES256")
                let sent = claims()
                let token = try PlatformKeysSecureEnclave.signJwt(sent, key: key)
                let verified = try SignVerifyJwt.validateToken(
                    token, verifyKey: key.publicJwk(), alg: "ES256", issuer: issuer, audience: audience)
                try expectEqual(verified.alg, "ES256", "verified alg")
                try expectClaims(verified.claims, sent)
            }
        }

        check("platform-key/secure-enclave/ecdh-es-a256kw-p-256", skip: noSecureEnclave) {
            try withKeyTag(tagPrefix + "secure-enclave-ecdh-es-p-256", delete: PlatformKeysSecureEnclave.delete) { tag in
                let key = try PlatformKeysSecureEnclave.create(tag: tag, algorithm: "ECDH-ES")
                let publicJwk = try key.publicJwk()
                try expectEqual(stringMember(jsonObject(publicJwk), "crv"), "P-256", "crv")
                let token = try EncryptDecrypt.encryptTo(payload, recipientPublicKey: publicJwk)
                let decrypted = try PlatformKeysSecureEnclave.decrypt(token, key: key, allowedAlgs: [ecdhAlg], allowedEnc: [ecdhEnc])
                try expectSame(decrypted.plaintext, payload, "plaintext")
            }
        }

        // Never skips: `generate` refuses ES384 for the Secure Enclave before it checks that one
        // is available (CATALOG.md, check 44).
        check("platform-key/secure-enclave/rejects-es384") {
            try withKeyTag(tagPrefix + "secure-enclave-rejects-es384", delete: PlatformKeysSecureEnclave.delete) { tag in
                try expectCode(VerifyAllowList.rejectionCode {
                    _ = try PlatformKeysSecureEnclave.create(tag: tag, algorithm: "ES384")
                }, "UnsupportedAlgorithm")
                try expectCode(VerifyAllowList.rejectionCode {
                    _ = try PlatformKeysSecureEnclave.open(tag: tag, algorithm: "ES384")
                }, "KeyNotFound")
            }
        }

        // ML-DSA (SignVerifyMlDsa.swift). Every ML-DSA call runs on that file's 1 MiB thread.
        check("jwk/generate/akp-ml-dsa-65") {
            let keys = try SignVerifyMlDsa.generateKey(alg: "ML-DSA-65")
            let key = try jsonObject(keys.privateJwk)
            try expectEqual(stringMember(key, "kty"), "AKP", "kty")
            try expectEqual(stringMember(key, "alg"), "ML-DSA-65", "alg")
            try expect(stringMember(key, "priv") != nil, "the private key has no priv")
            let pub = try jsonObject(keys.publicJwk)
            try expect(pub["priv"] == nil, "the public key still has priv")
            try expectSameString(stringMember(pub, "pub"), stringMember(key, "pub"), "pub")
            try expectEqual(try base64urlDecode(text: stringMember(pub, "pub") ?? "").count, 1952, "pub bytes")
        }

        for (alg, signatureBytes) in [("ML-DSA-44", 2420), ("ML-DSA-65", 3309), ("ML-DSA-87", 4627)] {
            check("jws/sign-verify/\(alg.lowercased())") {
                let keys = try SignVerifyMlDsa.generateKey(alg: alg)
                let token = try SignVerifyMlDsa.signCompact(payload, privateJwk: keys.privateJwk, alg: alg)
                let verified = try SignVerifyMlDsa.verifyCompact(token, publicJwk: keys.publicJwk, allowedAlgs: [alg])
                try expectEqual(verified.alg, alg, "verified alg")
                try expectSame(verified.payload, payload, "payload")
                let signature = String(token.split(separator: ".", omittingEmptySubsequences: false).last ?? "")
                try expectEqual(try base64urlDecode(text: signature).count, signatureBytes, "signature bytes")
            }
        }

        check("jwt/sign-verify/ml-dsa-65") {
            let keys = try SignVerifyMlDsa.generateKey(alg: "ML-DSA-65")
            let sent = claims()
            let token = try SignVerifyMlDsa.issueToken(sent, privateJwk: keys.privateJwk, alg: "ML-DSA-65")
            let verified = try SignVerifyMlDsa.validateToken(
                token, publicJwk: keys.publicJwk, alg: "ML-DSA-65", issuer: issuer, audience: audience)
            try expectEqual(verified.alg, "ML-DSA-65", "verified alg")
            try expectClaims(verified.claims, sent)
        }

        check("jws/verify/rejects-ml-dsa-not-allowed") {
            let keys = try SignVerifyMlDsa.generateKey(alg: "ML-DSA-65")
            let token = try SignVerifyMlDsa.signCompact(payload, privateJwk: keys.privateJwk, alg: "ML-DSA-65")
            for allowed in [["ES256"], ["ML-DSA-44", "ML-DSA-87"]] {
                try expectCode(VerifyAllowList.rejectionCode {
                    _ = try SignVerifyMlDsa.verifyCompact(token, publicJwk: keys.publicJwk, allowedAlgs: allowed)
                }, "AlgorithmNotAllowed")
            }
        }

        check("jwt/verify-with-jwks/ml-dsa-beside-ec") {
            let ec = try jwkGenerateForAlg(alg: "ES256")
            let mlDsa = try SignVerifyMlDsa.generateKey(alg: "ML-DSA-65")
            let jwks = try KeysJwks.publicJwks([("key-1", ec), ("key-2", mlDsa.publicJwk)])
            let allowed = ["ES256", "ML-DSA-65"]
            let pqToken = try SignVerifyMlDsa.issueToken(claims(), privateJwk: withKid(mlDsa.privateJwk, "key-2"), alg: "ML-DSA-65")
            let byMlDsa = try SignVerifyMlDsa.validateWithJwks(pqToken, jwks: jwks, allowedAlgs: allowed, issuer: issuer, audience: audience)
            try expectEqual(byMlDsa.alg, "ML-DSA-65", "alg")
            try expectEqual(byMlDsa.kid, "key-2", "kid")
            try expectEqual(byMlDsa.keyIndex, 1, "keyIndex")
            let ecToken = try SignVerifyJwt.issueToken(claims(), signKey: withKid(ec, "key-1"), alg: "ES256")
            let byEc = try SignVerifyMlDsa.validateWithJwks(ecToken, jwks: jwks, allowedAlgs: allowed, issuer: issuer, audience: audience)
            try expectEqual(byEc.alg, "ES256", "alg")
            try expectEqual(byEc.kid, "key-1", "kid")
            try expectEqual(byEc.keyIndex, 0, "keyIndex")
        }

        // Key objects (ReuseKeyObject.swift). Every key object and key set is closed at the end of
        // its check, also when the check fails (`withKey`, `defer`).
        check("key/from-jwk/public-members") {
            let privateJwk = try jwkGenerateForAlg(alg: "ES256")
            let publicJwk = try jwkToPublic(jwk: privateJwk)
            let expectedThumbprint = try jwkThumbprint(jwk: publicJwk)
            let jwk = try jsonObject(privateJwk)
            for (name, source, isPrivate) in [("private", privateJwk, true), ("public", publicJwk, false)] {
                try ReuseKeyObject.withKey(source, alg: "ES256") { key in
                    try expectEqual(key.alg(), "ES256", "\(name) alg")
                    try expectEqual(key.kty(), "EC", "\(name) kty")
                    try expectEqual(key.crv(), "P-256", "\(name) crv")
                    try expectEqual(key.isPrivate(), isPrivate, "\(name) isPrivate")
                    let exported = try jsonObject(key.publicJwk())
                    try expect(exported["d"] == nil, "the \(name) key's publicJwk has d")
                    try expectSameString(stringMember(exported, "x"), stringMember(jwk, "x"), "\(name) publicJwk x")
                    try expectSameString(stringMember(exported, "y"), stringMember(jwk, "y"), "\(name) publicJwk y")
                    try expectEqual(key.thumbprint(), expectedThumbprint, "\(name) thumbprint")
                }
            }
        }

        check("key/jws/sign-verify-many") {
            let privateJwk = try jwkGenerateForAlg(alg: "ES256")
            let publicJwk = try jwkToPublic(jwk: privateJwk)
            try ReuseKeyObject.withKey(privateJwk, alg: "ES256") { signer in
                try ReuseKeyObject.withKey(publicJwk, alg: "ES256") { verifier in
                    let tokens = try ReuseKeyObject.signMany([payload, payload, payload], key: signer, alg: "ES256")
                    try expectEqual(tokens.count, 3, "tokens")
                    for token in tokens {
                        let verified = try ReuseKeyObject.verifyCompact(token, key: verifier, alg: "ES256")
                        try expectEqual(verified.alg, "ES256", "verified alg")
                        try expectSame(verified.payload, payload, "payload")
                    }
                }
            }
        }

        check("key/jwt/sign-verify") {
            let privateJwk = try jwkGenerateForAlg(alg: "ES256")
            let publicJwk = try jwkToPublic(jwk: privateJwk)
            try ReuseKeyObject.withKey(privateJwk, alg: "ES256") { signer in
                try ReuseKeyObject.withKey(publicJwk, alg: "ES256") { verifier in
                    let sent = claims()
                    let token = try ReuseKeyObject.issueToken(sent, key: signer, alg: "ES256")
                    let verified = try ReuseKeyObject.validateToken(token, key: verifier, alg: "ES256", issuer: issuer, audience: audience)
                    try expectEqual(verified.alg, "ES256", "verified alg")
                    try expectClaims(verified.claims, sent)
                }
            }
        }

        check("key/from-jwk/rejects-wrong-alg") {
            let privateJwk = try jwkGenerateForAlg(alg: "ES256")
            var made: Key?
            defer { made?.close() }
            try expectCode(VerifyAllowList.rejectionCode {
                made = try ReuseKeyObject.importKey(privateJwk, alg: "RS256")
            }, "KeyAlgorithmMismatch")
            try expect(made == nil, "a key object was made")
        }

        check("key-set/from-jwks/selects-by-kid") {
            let first = try jwkGenerateForAlg(alg: "ES256")
            let second = try jwkGenerateForAlg(alg: "ES256")
            let keySet = try ReuseKeyObject.importKeySet(KeysJwks.publicJwks([("key-1", first), ("key-2", second)]))
            defer { keySet.close() }
            let token = try ReuseKeyObject.withKey(withKid(second, "key-2"), alg: "ES256") { signer in
                try ReuseKeyObject.issueToken(claims(), key: signer, alg: "ES256")
            }
            let verified = try ReuseKeyObject.validateWithKeySet(
                token, keySet: keySet, allowedAlgs: ["ES256"], issuer: issuer, audience: audience)
            try expectEqual(verified.kid, "key-2", "kid")
            try expectEqual(verified.keyIndex, 1, "keyIndex")
        }

        check("key/release/then-invalid-key") {
            let privateJwk = try jwkGenerateForAlg(alg: "ES256")
            let key = try ReuseKeyObject.importKey(withKid(privateJwk, "key-1"), alg: "ES256")
            defer { key.close() }
            let keySet = try ReuseKeyObject.importKeySet(KeysJwks.publicJwks([("key-1", privateJwk)]))
            defer { keySet.close() }
            let token = try ReuseKeyObject.issueToken(claims(), key: key, alg: "ES256")
            key.close()
            keySet.close()
            key.close()  // a second close does nothing
            keySet.close()
            try expectCode(VerifyAllowList.rejectionCode {
                _ = try ReuseKeyObject.signMany([payload], key: key, alg: "ES256")
            }, "InvalidKey")
            try expectCode(VerifyAllowList.rejectionCode {
                _ = try ReuseKeyObject.validateWithKeySet(token, keySet: keySet, allowedAlgs: ["ES256"], issuer: issuer, audience: audience)
            }, "InvalidKey")
        }

        return checks
    }
}

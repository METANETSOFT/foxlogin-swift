import CFoxMLDSA
import Crypto
import Foundation
import FoxLogin
import FoxLoginServer
import XCTest

/// Server-side token verification (contract 0.10): EdDSA and ML-DSA-44, the key named by `kid`
/// decides the algorithm. Offline: local keys, a mock transport for the key set.
final class TokenVerifierTests: XCTestCase {
    private static let edKid = "eu-v1"
    private static let mlKid = "eu-pq-v1"

    private let edPrivate = Curve25519.Signing.PrivateKey()
    private var mlPublic = [UInt8](repeating: 0, count: Int(FOXLOGIN_MLDSA44_PUBLICKEYBYTES))
    private var mlSecret = [UInt8](repeating: 0, count: Int(FOXLOGIN_MLDSA44_SECRETKEYBYTES))
    private var keys: [String: FoxVerificationKey] = [:]

    override func setUpWithError() throws {
        var seed = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 { seed[i] = UInt8.random(in: 0...255) }
        XCTAssertEqual(foxlogin_mldsa44_keypair_from_seed(&mlPublic, &mlSecret, seed), 0)
        keys = [
            Self.edKid: try .ed25519(edPrivate.publicKey.rawRepresentation),
            Self.mlKid: try .mlDsa44(Data(mlPublic)),
        ]
    }

    private static func b64(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func b64(_ object: [String: Any]) -> String {
        b64(try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]))
    }

    private static func fromB64(_ s: String) -> Data {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!
    }

    private static var now: Int { Int(Date().timeIntervalSince1970) }

    private static func claims(_ extra: [String: Any] = [:]) -> [String: Any] {
        var c: [String: Any] = [
            "iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1",
            "labels": ["plan": "pro", "roles": ["owner"]], "iat": now, "exp": now + 600,
        ]
        for (k, v) in extra { c[k] = v }
        return c
    }

    /// A token whose header says `alg`; signed with ML-DSA-44 when `signWith` is `ML-DSA-44`,
    /// else with Ed25519.
    private func token(_ alg: String, _ kid: String?, claims: [String: Any] = TokenVerifierTests.claims(),
                       signWith: String? = nil) throws -> String {
        var header: [String: Any] = ["alg": alg, "typ": "JWT"]
        if let kid { header["kid"] = kid }
        let input = "\(Self.b64(header)).\(Self.b64(claims))"
        let bytes = [UInt8](input.utf8)
        let signature: Data
        if (signWith ?? alg) == "ML-DSA-44" {
            var sig = [UInt8](repeating: 0, count: Int(FOXLOGIN_MLDSA44_BYTES))
            XCTAssertEqual(foxlogin_mldsa44_sign_deterministic(&sig, bytes, bytes.count, mlSecret), 0)
            signature = Data(sig)
        } else {
            signature = try edPrivate.signature(for: Data(bytes))
        }
        return "\(input).\(Self.b64(signature))"
    }

    private func refused(_ token: String, keys: [String: FoxVerificationKey]? = nil, applicationId: String? = nil,
                         algorithm: String? = nil, file: StaticString = #filePath, line: UInt = #line) async -> FoxLoginError {
        do {
            _ = try await FoxTokenVerifier().verify(token, applicationId: applicationId, keys: keys ?? self.keys, algorithm: algorithm)
            XCTFail("the token was accepted", file: file, line: line)
        } catch let error as FoxLoginError {
            return error
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
        return FoxLoginError(status: 0, code: "none", message: "")
    }

    /// Asserts that `token` is refused with an error whose message contains `message` and,
    /// when given, whose code is `code`.
    private func expectRefused(_ token: String, keys: [String: FoxVerificationKey]? = nil, applicationId: String? = nil,
                               algorithm: String? = nil, message: String = "", code: String? = nil,
                               file: StaticString = #filePath, line: UInt = #line) async {
        let error = await refused(token, keys: keys, applicationId: applicationId, algorithm: algorithm, file: file, line: line)
        if !message.isEmpty {
            XCTAssertTrue(error.message.contains(message), "\(error.message) lacks \(message)", file: file, line: line)
        }
        if let code { XCTAssertEqual(error.code, code, file: file, line: line) }
    }

    func testAcceptsBothAlgorithmsWithTheKeyNamedByKid() async throws {
        let verifier = FoxTokenVerifier()
        let ed = try await verifier.verify(try token("EdDSA", Self.edKid), applicationId: "app_1", keys: keys)
        XCTAssertEqual(ed.sub, "usr_eu_1")
        XCTAssertEqual(ed.labels["plan"], .string("pro"))
        XCTAssertEqual(ed.labels["roles"], .array([.string("owner")]))
        let ml = try await verifier.verify(
            try token("ML-DSA-44", Self.mlKid, claims: Self.claims(["amr": ["pwd", "totp"], "auth_time": Self.now, "mfa": true])),
            applicationId: "app_1", keys: keys)
        XCTAssertEqual(ml.rgn, "EU")
        XCTAssertEqual(ml.amr, ["pwd", "totp"])
        XCTAssertTrue(ml.mfa)
    }

    func testATokenCannotChooseItsAlgorithm() async throws {
        var e = await refused(try token("ML-DSA-44", Self.edKid))
        XCTAssertTrue(e.message.contains("algorithm of its key"))
        e = await refused(try token("EdDSA", Self.mlKid))
        XCTAssertTrue(e.message.contains("algorithm of its key"))
        for alg in ["none", "HS256", "RS256", "ES256", "ML-DSA-65"] {
            e = await refused(try token(alg, Self.edKid, signWith: "EdDSA"))
            XCTAssertEqual(e.code, "invalid_token")
            XCTAssertEqual(e.status, 401)
            XCTAssertTrue(e.message.contains("not accepted"), alg)
        }
        let unsigned = "\(Self.b64(["alg": "none", "kid": Self.edKid])).\(Self.b64(Self.claims()))."
        await expectRefused(unsigned, code: "invalid_token")
        await expectRefused(try token("EdDSA", nil), message: "key id")
        await expectRefused(try token("EdDSA", "other"), message: "Unknown key id")
    }

    func testTheApplicationsAlgorithmCanBePinned() async throws {
        let e = await refused(try token("EdDSA", Self.edKid), algorithm: "ML-DSA-44")
        XCTAssertTrue(e.message.contains("signed with ML-DSA-44"))
        _ = try await FoxTokenVerifier().verify(try token("ML-DSA-44", Self.mlKid), applicationId: "app_1", keys: keys, algorithm: "ML-DSA-44")
        await expectRefused(try token("EdDSA", Self.edKid), algorithm: "RS256", code: "invalid_option")
    }

    func testSignaturesAndClaimsAreCheckedForBothAlgorithms() async throws {
        for (alg, kid) in [("EdDSA", Self.edKid), ("ML-DSA-44", Self.mlKid)] {
            let parts = try token(alg, kid).split(separator: ".").map(String.init)
            var sig = Self.fromB64(parts[2])
            sig[10] ^= 1
            await expectRefused("\(parts[0]).\(parts[1]).\(Self.b64(sig))", message: "Signature")
            let otherPayload = "\(parts[0]).\(Self.b64(Self.claims(["sub": "usr_eu_2"]))).\(parts[2])"
            await expectRefused(otherPayload, message: "Signature")
            if alg == "ML-DSA-44" {
                await expectRefused("\(parts[0]).\(parts[1]).\(Self.b64(Data(count: 64)))", message: "wrong length")
            }
            await expectRefused(try token(alg, kid, claims: Self.claims(["exp": Self.now - 61])), message: "expired")
            _ = try await FoxTokenVerifier().verify(try token(alg, kid, claims: Self.claims(["exp": Self.now - 30])), applicationId: "app_1", keys: keys)
            await expectRefused(try token(alg, kid, claims: Self.claims(["nbf": Self.now + 120])), message: "not valid yet")
            _ = try await FoxTokenVerifier().verify(try token(alg, kid, claims: Self.claims(["nbf": Self.now + 30])), applicationId: "app_1", keys: keys)
            await expectRefused(try token(alg, kid, claims: Self.claims(["iss": "https://evil.example"])), message: "issuer")
            await expectRefused(try token(alg, kid, claims: Self.claims(["sub": ""])), message: "subject")
            await expectRefused(try token(alg, kid), applicationId: "app_2", code: "wrong_application")
            await expectRefused("abc.def", code: "invalid_token")
        }
    }

    private func fixture(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func testTheRfc9964ExampleVerifiesWithTheVendoredMldsa() throws {
        let fixture = try fixture("rfc9964-ml-dsa-44")
        let jwk = try XCTUnwrap(fixture["jwk"] as? [String: Any])
        let jwks = try JSONSerialization.data(withJSONObject: ["keys": [jwk]])
        let key = try XCTUnwrap(try FoxTokenVerifier.parseJWKSKeys(jwks)[jwk["kid"] as! String])
        XCTAssertEqual(key.algorithm, "ML-DSA-44")
        let parts = (fixture["jws"] as! String).split(separator: ".").map(String.init)
        let input = Data("\(parts[0]).\(parts[1])".utf8)
        var sig = Self.fromB64(parts[2])
        XCTAssertTrue(try FoxTokenVerifier.verifyMlDsa44(key: key.publicKey, input: input, signature: sig))
        sig[0] ^= 1
        XCTAssertFalse(try FoxTokenVerifier.verifyMlDsa44(key: key.publicKey, input: input, signature: sig))
        // The example's all-zero seed gives its public key (FIPS 204 KeyGen).
        let priv = fixture["priv"] as! String
        let seed = stride(from: 0, to: 64, by: 2).map { i -> UInt8 in
            let start = priv.index(priv.startIndex, offsetBy: i)
            return UInt8(priv[start..<priv.index(start, offsetBy: 2)], radix: 16)!
        }
        var pk = [UInt8](repeating: 0, count: Int(FOXLOGIN_MLDSA44_PUBLICKEYBYTES))
        var sk = [UInt8](repeating: 0, count: Int(FOXLOGIN_MLDSA44_SECRETKEYBYTES))
        XCTAssertEqual(foxlogin_mldsa44_keypair_from_seed(&pk, &sk, seed), 0)
        XCTAssertEqual(Self.b64(Data(pk)), jwk["pub"] as? String)
    }

    func testAnMldsa44SignatureMadeByBouncyCastleVerifies() throws {
        // Cross-implementation check: signed with the library of the Java and Kotlin SDKs.
        let fixture = try fixture("bouncycastle-ml-dsa-44")
        let pub = Self.fromB64(fixture["pub"] as! String)
        let parts = (fixture["jws"] as! String).split(separator: ".").map(String.init)
        let sig = Self.fromB64(parts[2])
        XCTAssertTrue(try FoxTokenVerifier.verifyMlDsa44(key: pub, input: Data("\(parts[0]).\(parts[1])".utf8), signature: sig))
        XCTAssertFalse(try FoxTokenVerifier.verifyMlDsa44(key: pub, input: Data("\(parts[0]).e30".utf8), signature: sig))
    }

    func testTheJwksIsFetchedWithBothKeyTypesAndAnUnknownKidRefetchesAtMostEvery30Seconds() async throws {
        let jwks: [String: Any] = ["keys": [
            ["kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": Self.edKid,
             "x": Self.b64(edPrivate.publicKey.rawRepresentation)],
            ["kty": "AKP", "alg": "ML-DSA-44", "use": "sig", "kid": Self.mlKid, "pub": Self.b64(Data(mlPublic))],
            ["kty": "RSA", "kid": "rsa", "n": "x", "e": "AQAB"],
        ]]
        let transport = MockTransport(routes: ["/.well-known/jwks.json": .response(status: 200, body: jwks)])
        let clock = TestClock()
        let verifier = FoxTokenVerifier(transport: transport, clock: { clock.now })
        _ = try await verifier.verify(try token("ML-DSA-44", Self.mlKid), applicationId: "app_1")
        _ = try await verifier.verify(try token("EdDSA", Self.edKid), applicationId: "app_1")
        var fetches = await transport.recorder.count(path: "/.well-known/jwks.json")
        XCTAssertEqual(fetches, 1)
        let host = await transport.recorder.calls.first?.host
        XCTAssertEqual(host, "api.foxlogin.app")
        do { _ = try await verifier.verify(try token("EdDSA", "new"), applicationId: "app_1"); XCTFail() } catch {}
        fetches = await transport.recorder.count(path: "/.well-known/jwks.json")
        XCTAssertEqual(fetches, 1)
        clock.advance(31)
        do { _ = try await verifier.verify(try token("EdDSA", "new"), applicationId: "app_1"); XCTFail() } catch {}
        fetches = await transport.recorder.count(path: "/.well-known/jwks.json")
        XCTAssertEqual(fetches, 2)
        clock.advance(3600)
        // The verifier's clock also checks exp: this token outlives the jump.
        _ = try await verifier.verify(try token("EdDSA", Self.edKid, claims: Self.claims(["exp": Self.now + 3 * 3600])), applicationId: "app_1")
        fetches = await transport.recorder.count(path: "/.well-known/jwks.json")
        XCTAssertEqual(fetches, 3)
    }

    func testAFailingJwksEndpointIsReported() async throws {
        let transport = MockTransport(routes: ["/.well-known/jwks.json": .response(status: 503, body: [:])])
        do {
            _ = try await FoxTokenVerifier(transport: transport).verify(try token("EdDSA", Self.edKid), applicationId: "app_1")
            XCTFail("accepted")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "jwks_fetch_failed")
            XCTAssertTrue(error.retryable)
        }
    }

    func testRequireFreshAuthChecksAuthTimeAndTheSecondFactor() async throws {
        let n = Self.now
        let fresh = try await FoxTokenVerifier().verify(try token("EdDSA", Self.edKid, claims: Self.claims(["auth_time": n - 60])), applicationId: "app_1", keys: keys)
        try FoxTokenVerifier.requireFreshAuth(fresh, maxAge: 300)
        XCTAssertThrowsError(try FoxTokenVerifier.requireFreshAuth(fresh, maxAge: 30)) { error in
            let e = error as! FoxLoginError
            XCTAssertEqual(e.code, "step_up_required")
            XCTAssertEqual(e.status, 403)
            XCTAssertEqual(e.details["factor"], .string("password"))
        }
        XCTAssertThrowsError(try FoxTokenVerifier.requireFreshAuth(fresh, mfa: true)) { error in
            XCTAssertEqual((error as! FoxLoginError).details["factor"], .string("mfa"))
        }
        let mfa = try await FoxTokenVerifier().verify(
            try token("ML-DSA-44", Self.mlKid, claims: Self.claims(["auth_time": n, "mfa": true, "mfa_time": n - 600])), applicationId: "app_1", keys: keys)
        try FoxTokenVerifier.requireFreshAuth(mfa, mfa: true)
        XCTAssertThrowsError(try FoxTokenVerifier.requireFreshAuth(mfa, mfaMaxAge: 300))
    }

    // Flexible identifiers: a restricted (requirements) token is never a signed-in user.
    func testARequirementsTokenIsRefusedWithRequirementsPending() async throws {
        let restricted = try token("EdDSA", Self.edKid, claims: Self.claims(["req": ["data_required", "verification_required"]]))
        let e = await refused(restricted, applicationId: "app_1")
        XCTAssertEqual(e.status, 403)
        XCTAssertEqual(e.code, FoxLoginErrorCode.requirementsPending)
        XCTAssertTrue(e.isRequirementsPending)
        XCTAssertEqual(e.details["requirements"], .array([.string("data_required"), .string("verification_required")]))

        // An empty list is a full session.
        let full = try await FoxTokenVerifier().verify(
            try token("EdDSA", Self.edKid, claims: Self.claims(["req": [String]()])), applicationId: "app_1", keys: keys)
        XCTAssertEqual(full.requirements, [])
    }

    func testIdentifierClaimsAreOptional() async throws {
        let verifier = FoxTokenVerifier()
        let noEmail = try await verifier.verify(try token("EdDSA", Self.edKid), applicationId: "app_1", keys: keys)
        XCTAssertNil(noEmail.email)
        XCTAssertNil(noEmail.emailVerified)
        XCTAssertNil(noEmail.phoneNumber)
        XCTAssertNil(noEmail.preferredUsername)

        let all = try await verifier.verify(try token("EdDSA", Self.edKid, claims: Self.claims([
            "phone_number": "+905****4567", "phone_number_verified": true, "preferred_username": "ece",
        ])), applicationId: "app_1", keys: keys)
        XCTAssertEqual(all.phoneNumber, "+905****4567")
        XCTAssertEqual(all.phoneNumberVerified, true)
        XCTAssertEqual(all.preferredUsername, "ece")
        XCTAssertNil(all.email)
    }

    // fox-operations#3960: every application in a region signs with the same region key, so a
    // valid signature alone never says which application issued the token. By default `verify`
    // must refuse to say "yes" without being told which application it is checking for, and
    // must refuse a token signed for a different application even though the signature is valid.
    func testVerifyRejectsByDefaultWithoutApplicationIdAndRejectsACrossTenantToken() async throws {
        let e = await refused(try token("EdDSA", Self.edKid))
        XCTAssertEqual(e.status, 401)
        XCTAssertEqual(e.code, FoxLoginErrorCode.missingApplicationId)

        // Same region key, different application: the attack in the issue.
        let otherTenant = try token("EdDSA", Self.edKid, claims: Self.claims(["app": "app_evil", "aud": "app_evil"]))
        await expectRefused(otherTenant, applicationId: "app_1", code: "wrong_application")

        // A legacy token with no `aud` still falls back to `app` for the comparison.
        let legacy = try token("EdDSA", Self.edKid, claims: {
            var c = Self.claims(); c.removeValue(forKey: "aud"); return c
        }())
        _ = try await FoxTokenVerifier().verify(legacy, applicationId: "app_1", keys: keys)
        await expectRefused(legacy, applicationId: "app_2", code: "wrong_application")

        // multiApp opts a backend in explicitly instead of defaulting to accept-any-application.
        let claims = try await FoxTokenVerifier().verify(try token("EdDSA", Self.edKid), multiApp: true, keys: keys)
        XCTAssertEqual(claims.aud ?? claims.app, "app_1")
    }
}

/// A settable clock for the cache tests.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date()

    var now: Date {
        lock.lock(); defer { lock.unlock() }
        return current
    }

    func advance(_ seconds: TimeInterval) {
        lock.lock(); defer { lock.unlock() }
        current = current.addingTimeInterval(seconds)
    }
}

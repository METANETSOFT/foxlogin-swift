import XCTest
@testable import FoxLogin

private let nativeUser: [String: Any] = [
    "id": "usr_eu1_8f2c91a7",
    "region": "EU",
    "email": "elif@example.com",
    "email_verified": true,
    "name": "Elif Kaya",
    "country": "NL",
    "status": "active",
    "labels": [String: String](),
    "created_at": "2026-12-02T00:00:00Z",
    "last_sign_in_at": NSNull(),
]

final class NativeSignInTests: XCTestCase {
    func testNonceIsRandomAndHashedAsHex() {
        let a = NativeNonce.create()
        let b = NativeNonce.create()
        XCTAssertNotEqual(a.raw, b.raw)
        XCTAssertEqual(a.raw.count, 43)
        XCTAssertEqual(a.hashed, NativeNonce.sha256Hex(a.raw))
        XCTAssertEqual(
            NativeNonce.sha256Hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        XCTAssertFalse(a.description.contains(a.raw), "the raw nonce is not printed")
    }

    func testSignInWithIdTokenSendsTheTokenAndReadsEachAnswer() async throws {
        let session: [String: Any] = [
            "user": nativeUser, "session_id": "ses_1", "access_token": "at1",
            "refresh_token": "rt1", "token_type": "Bearer", "expires_in": 600,
        ]
        let transport = MockTransport(routes: [
            // A name: a new Apple user; a country: signed in; else the email is taken.
            "/v1/client/oauth/native": .handler { call in
                if call.bodyJSON["name"] != nil { return (200, ["status": "country_required", "ticket": "fxc_1"], [:]) }
                if call.bodyJSON["country"] != nil { return (200, session, [:]) }
                return (200, ["status": "link_required", "ticket": "fxl_1", "region": "eu"], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        let first = try await fox.signInWithIdToken(provider: "apple", idToken: "tok", nonce: "n-1234567890abcdef", name: "  Elif Kaya ")
        XCTAssertEqual(first, .countryRequired(ticket: "fxc_1"))
        let second = try await fox.signInWithIdToken(provider: "google", idToken: "tok", nonce: "n-1234567890abcdef")
        XCTAssertEqual(second, .linkRequired(ticket: "fxl_1", region: "eu"))
        let third = try await fox.signInWithIdToken(provider: "google", idToken: "tok", nonce: "n-1234567890abcdef", country: "NL")
        guard case .completed(.signedIn(let user)) = third else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.id, "usr_eu1_8f2c91a7")
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at1")

        let calls = await transport.recorder.calls.filter { $0.path == "/v1/client/oauth/native" }
        XCTAssertEqual(calls.count, 3)
        XCTAssertEqual(calls[0].bodyJSON["provider"] as? String, "apple")
        XCTAssertEqual(calls[0].bodyJSON["id_token"] as? String, "tok")
        XCTAssertEqual(calls[0].bodyJSON["nonce"] as? String, "n-1234567890abcdef")
        XCTAssertEqual(calls[0].bodyJSON["name"] as? String, "Elif Kaya")
        XCTAssertEqual(calls[2].bodyJSON["country"] as? String, "NL")
    }

    func testOtherProvidersAreRefusedBeforeSending() async throws {
        let transport = MockTransport(routes: [:])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        do {
            _ = try await fox.signInWithIdToken(provider: "github", idToken: "tok", nonce: "n-1234567890abcdef")
            XCTFail("expected invalid_provider")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_provider")
            XCTAssertEqual(error.status, 0)
        }
        let calls = await transport.recorder.calls.filter { $0.path == "/v1/client/oauth/native" }
        XCTAssertTrue(calls.isEmpty)
    }
}

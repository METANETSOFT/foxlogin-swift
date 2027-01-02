import Foundation
import XCTest
@testable import FoxLogin

// An unverified social email confirmed with a code, and linking / unlinking
// social accounts while signed in, offline.

private let socialUser: [String: Any] = [
    "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
    "name": NSNull(), "country": "DE", "status": "active", "labels": [String: String](),
    "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": NSNull(),
]

private let socialSession: [String: Any] = [
    "user": socialUser, "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
    "token_type": "Bearer", "expires_in": 600,
]

private let linked: [String: Any] = [
    "provider": "github", "email": NSNull(), "linked_at": "2026-12-16T10:00:00Z", "last_used_at": NSNull(),
]

final class SocialAccountsTests: XCTestCase {
    func testRedirectReadsEmailCodeRequiredAndSocialLinkReady() async throws {
        let code = try parseGoogleRedirect(URL(string: "myapp://auth?fox_status=email_code_required&fox_ticket=fxc_1&fox_region=tr&state=s1")!, expectedState: "s1")
        XCTAssertEqual(code, .emailCodeRequired(ticket: "fxc_1", region: "tr", state: "s1"))
        let ready = try parseGoogleRedirect(URL(string: "myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_2&fox_region=eu")!)
        XCTAssertEqual(ready, .socialLinkReady(ticket: "fxc_2", region: "eu", state: nil))
        let noRegion = try parseGoogleRedirect(URL(string: "myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_3&fox_region=")!)
        XCTAssertEqual(noRegion, .socialLinkReady(ticket: "fxc_3", region: nil, state: nil))

        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: MockTransport(routes: [:]))
        let handled = try await fox.handleRedirect(URL(string: "myapp://auth?fox_status=email_code_required&fox_ticket=fxc_1&fox_region=tr&state=s1")!, expectedState: "s1")
        XCTAssertEqual(handled, .emailCodeRequired(ticket: "fxc_1", region: "tr"))
        let handledLink = try await fox.handleSocialRedirect(URL(string: "myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_2&fox_region=eu")!)
        XCTAssertEqual(handledLink, .socialLinkReady(ticket: "fxc_2", region: "eu"))
    }

    func testNativeSignInReadsEmailCodeRequired() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/oauth/native": .response(status: 200, body: ["status": "email_code_required", "ticket": "fxc_9", "region": "eu"]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        let result = try await fox.signInWithIdToken(provider: "google", idToken: "tok", nonce: "n-1234567890abcdef")
        XCTAssertEqual(result, .emailCodeRequired(ticket: "fxc_9", region: "eu"))
    }

    func testEmailCodeStartAndFinishGoToTheTicketRegion() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/oauth/email_code/start": .response(status: 202, body: ["status": "code_sent", "email": "e•••@b.com"]),
            "/v1/client/oauth/email_code": .handler { call in
                switch call.bodyJSON["code"] as? String {
                case "111111": return (200, ["status": "country_required", "ticket": "fxc_c"], [:])
                case "222222": return (200, ["status": "link_required", "ticket": "fxl_1", "region": "eu"], [:])
                case "333333": return (200, socialSession, [:])
                default: return (400, ["error": ["code": "invalid_code", "message": "x"]], [:])
                }
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        let sent = try await fox.startSocialEmailCode(ticket: "fxc_1", region: "tr")
        XCTAssertEqual(sent, SocialEmailCodeSent(status: "code_sent", email: "e•••@b.com"))
        let country = try await fox.finishSocialEmailCode(ticket: "fxc_1", code: "111111", region: "tr")
        XCTAssertEqual(country, .countryRequired(ticket: "fxc_c"))
        let link = try await fox.finishSocialEmailCode(ticket: "fxc_1", code: "222222", country: "TR", region: "tr")
        XCTAssertEqual(link, .linkRequired(ticket: "fxl_1", region: "eu"))
        let done = try await fox.finishSocialEmailCode(ticket: "fxc_1", code: "333333")
        guard case .completed(.signedIn(let user)) = done else { return XCTFail("expected signedIn, got \(done)") }
        XCTAssertEqual(user.id, "usr_eu_1")
        do {
            _ = try await fox.finishSocialEmailCode(ticket: "fxc_1", code: "000000", region: "tr")
            XCTFail("expected invalid_code")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_code")
        }

        let calls = await transport.recorder.calls
        let start = calls.first { $0.path == "/v1/client/oauth/email_code/start" }
        XCTAssertEqual(start?.method, "POST")
        XCTAssertEqual(start?.host, "tr.auth.foxlogin.app")
        XCTAssertEqual(start?.bodyJSON["ticket"] as? String, "fxc_1")
        XCTAssertNil(start?.headers["authorization"])
        XCTAssertEqual(start?.headers["x-fox-publishable-key"], "pk_live_eu_x")
        let finishes = calls.filter { $0.path == "/v1/client/oauth/email_code" }
        XCTAssertEqual(finishes.count, 4)
        XCTAssertEqual(finishes[0].host, "tr.auth.foxlogin.app")
        XCTAssertEqual(finishes[0].bodyJSON["ticket"] as? String, "fxc_1")
        XCTAssertEqual(finishes[0].bodyJSON["code"] as? String, "111111")
        XCTAssertNil(finishes[0].bodyJSON["country"])
        XCTAssertEqual(finishes[1].bodyJSON["country"] as? String, "TR")
        XCTAssertEqual(finishes[2].host, "eu.auth.foxlogin.app")
    }

    func testListStartFinishNativeAndUnlinkUseTheSession() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/oauth/native": .response(status: 200, body: socialSession),
            "/v1/client/social_accounts": .response(status: 200, body: ["data": [
                ["provider": "google", "email": "a@b.co", "linked_at": "2026-12-01T00:00:00Z", "last_used_at": "2026-12-15T00:00:00Z"] as [String: Any],
            ]]),
            "/v1/client/social_accounts/github/start": .response(status: 200, body: [
                "url": "https://eu.auth.foxlogin.app/v1/oauth/github/start?link_token=lt_1", "expires_in": 300,
            ]),
            "/v1/client/social_accounts/finish": .response(status: 200, body: linked),
            "/v1/client/social_accounts/native": .response(status: 200, body: [
                "provider": "apple", "email": "x@privaterelay.example", "linked_at": "2026-12-16T10:00:00Z", "last_used_at": NSNull(),
            ]),
            "/v1/client/social_accounts/github": .response(status: 204, body: nil),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        _ = try await fox.signInWithIdToken(provider: "google", idToken: "tok", nonce: "n-1234567890abcdef", country: "DE")

        let accounts = try await fox.listSocialAccounts()
        XCTAssertEqual(accounts, [SocialAccount(provider: "google", email: "a@b.co", linkedAt: "2026-12-01T00:00:00Z", lastUsedAt: "2026-12-15T00:00:00Z")])
        let start = try await fox.startSocialLink(provider: "github", redirectURI: "myapp://settings", state: "s1")
        XCTAssertEqual(start.url.absoluteString, "https://eu.auth.foxlogin.app/v1/oauth/github/start?link_token=lt_1")
        XCTAssertEqual(start.expiresIn, 300)
        let finished = try await fox.finishSocialLink(ticket: "fxc_l", region: "eu")
        XCTAssertEqual(finished, SocialAccount(provider: "github", email: nil, linkedAt: "2026-12-16T10:00:00Z", lastUsedAt: nil))
        let native = try await fox.linkSocialNative(provider: "apple", idToken: "idt", nonce: "n-raw")
        XCTAssertEqual(native.provider, "apple")
        try await fox.unlinkSocialAccount(provider: "github")

        let calls = await transport.recorder.calls.filter { $0.path.hasPrefix("/v1/client/social_accounts") }
        XCTAssertEqual(calls.map(\.method), ["GET", "POST", "POST", "POST", "DELETE"])
        XCTAssertEqual(calls.map(\.path), [
            "/v1/client/social_accounts",
            "/v1/client/social_accounts/github/start",
            "/v1/client/social_accounts/finish",
            "/v1/client/social_accounts/native",
            "/v1/client/social_accounts/github",
        ])
        for call in calls {
            XCTAssertEqual(call.headers["authorization"], "Bearer at1")
            XCTAssertEqual(call.headers["x-fox-publishable-key"], "pk_live_eu_x")
        }
        XCTAssertEqual(calls[1].bodyJSON["redirect_uri"] as? String, "myapp://settings")
        XCTAssertEqual(calls[1].bodyJSON["state"] as? String, "s1")
        XCTAssertEqual(calls[2].bodyJSON["ticket"] as? String, "fxc_l")
        XCTAssertEqual(calls[2].host, "eu.auth.foxlogin.app")
        XCTAssertEqual(calls[3].bodyJSON["provider"] as? String, "apple")
        XCTAssertEqual(calls[3].bodyJSON["id_token"] as? String, "idt")
        XCTAssertEqual(calls[3].bodyJSON["nonce"] as? String, "n-raw")
    }

    func testLinkingNeedsARecentSignInAndValidProviders() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/oauth/native": .response(status: 200, body: socialSession),
            "/v1/client/social_accounts/google/start": .response(status: 403, body: ["error": [
                "code": "reauthentication_required", "message": "x",
                "details": ["factors": ["password"]] as [String: Any],
            ] as [String: Any]]),
            "/v1/client/social_accounts/google": .response(status: 409, body: ["error": ["code": "last_sign_in_method", "message": "x"]]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        do {
            _ = try await fox.listSocialAccounts()
            XCTFail("expected signed_out")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "signed_out")
        }
        _ = try await fox.signInWithIdToken(provider: "google", idToken: "tok", nonce: "n-1234567890abcdef", country: "DE")
        do {
            _ = try await fox.startSocialLink(provider: "google", redirectURI: "myapp://settings")
            XCTFail("expected reauthentication_required")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "reauthentication_required")
            XCTAssertEqual(error.status, 403)
        }
        do {
            try await fox.unlinkSocialAccount(provider: "google")
            XCTFail("expected last_sign_in_method")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, FoxLoginErrorCode.lastSignInMethod)
        }
        for attempt in [
            { _ = try await fox.startSocialLink(provider: "myspace", redirectURI: "myapp://settings") },
            { _ = try await fox.linkSocialNative(provider: "github", idToken: "t", nonce: "n") },
        ] as [() async throws -> Void] {
            do {
                try await attempt()
                XCTFail("expected invalid_provider")
            } catch let error as FoxLoginError {
                XCTAssertEqual(error.code, "invalid_provider")
                XCTAssertEqual(error.status, 0)
            }
        }
        let start = await transport.recorder.calls.filter { $0.path == "/v1/client/social_accounts/google/start" }
        XCTAssertNotNil(start.first?.bodyJSON["state"])
    }

    func testAppleNativeOnlyIsRead() throws {
        let json = #"{"enabled": true, "native_only": true}"#.data(using: .utf8)!
        let apple = try JSONDecoder().decode(AppConfig.ProviderState.self, from: json)
        XCTAssertTrue(apple.enabled)
        XCTAssertTrue(apple.nativeOnly)
        let plain = try JSONDecoder().decode(AppConfig.ProviderState.self, from: #"{"enabled": false}"#.data(using: .utf8)!)
        XCTAssertFalse(plain.nativeOnly)
    }
}

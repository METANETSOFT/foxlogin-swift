import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
// Only the core and three feature products: this target does not depend on `FoxLogin`,
// `FoxLoginMfa`, `FoxLoginSms`, `FoxLoginHosted` or `FoxLoginInvitations`, so it also shows
// that the core and a subset of features build and work on their own.
import FoxLoginFrontend
import FoxLoginMagicLink
import FoxLoginPasskeys
import FoxLoginSocial

/// A fake transport: answers by path, records the paths it was asked for.
final class FakeTransport: FoxLoginTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [String] = []
    private let routes: [String: (Int, Any?)]

    init(_ routes: [String: (Int, Any?)]) { self.routes = routes }

    var paths: [String] {
        lock.lock(); defer { lock.unlock() }
        return recorded
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        let (status, body) = routes[url.path] ?? (404, ["error": ["code": "not_found", "message": "nope"]])
        if url.path != "/.well-known/foxlogin-configuration" {
            lock.lock(); recorded.append(url.path); lock.unlock()
        }
        let data = try body.map { try JSONSerialization.data(withJSONObject: $0) } ?? Data()
        return (data, HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!)
    }
}

private let user: [String: Any] = [
    "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
    "name": NSNull(), "country": "DE", "status": "active", "labels": [String: String](),
    "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": NSNull(),
]

private let session: [String: Any] = [
    "user": user, "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
    "token_type": "Bearer", "expires_in": 600,
]

final class SplitTests: XCTestCase {
    func testTheCoreSignsInWithAnInjectedTransport() async throws {
        let transport = FakeTransport([
            "/v1/client/locate": (200, ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": (200, session),
        ])
        let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_x", transport: transport)
        let result = try await fox.signIn(email: "a@b.com", password: "pw-long-enough")
        guard case .signedIn(let signedIn) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(signedIn.id, "usr_eu_1")
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at1")
    }

    func testAFeatureProductWorksWithTheCore() async throws {
        let passkey: [String: Any] = [
            "id": "pk_1", "name": "Phone", "backed_up": true,
            "created_at": "2026-12-10T00:00:00Z", "last_used_at": NSNull(),
        ]
        let transport = FakeTransport([
            "/v1/client/locate": (200, ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": (200, session),
            "/v1/client/passkeys": (200, ["data": [passkey]]),
        ])
        let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_x", transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "pw-long-enough")
        let passkeys = try await fox.listPasskeys()
        XCTAssertEqual(passkeys.map(\.id), ["pk_1"])
    }

    func testTheSocialRedirectIgnoresSignInLinks() async throws {
        let transport = FakeTransport([
            "/v1/client/oauth/token": (200, ["status": "mfa_required", "mfa_token": "mfa_2"]),
            "/v1/client/sign_in/magic_link/verify": (200, session),
        ])
        let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_x", transport: transport)
        let link = try await fox.handleSocialRedirect(URL(string: "myapp://auth?fox_magic=mlt_1&fox_region=eu")!)
        XCTAssertNil(link)
        XCTAssertEqual(transport.paths, [])

        let code = try await fox.handleSocialRedirect(URL(string: "myapp://auth?fox_code=c1&state=s1")!, expectedState: "s1")
        XCTAssertEqual(code, .completed(.mfaRequired(mfaToken: "mfa_2")))
        XCTAssertEqual(transport.paths.filter { $0 != "/v1/client/app" }, ["/v1/client/oauth/token"])
    }

    func testTheMagicLinkRedirectHandlesLinksOnly() async throws {
        let transport = FakeTransport([
            "/v1/client/oauth/token": (200, ["status": "mfa_required", "mfa_token": "mfa_2"]),
            "/v1/client/sign_in/magic_link/verify": (200, session),
        ])
        let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_x", transport: transport)
        let social = try await fox.handleMagicLinkRedirect(URL(string: "myapp://auth?fox_code=c1&state=s1")!)
        XCTAssertNil(social)
        XCTAssertEqual(transport.paths, [])

        let link = try await fox.handleMagicLinkRedirect(URL(string: "myapp://auth?fox_magic=mlt_1&fox_region=eu")!)
        guard case .signedIn(let signedIn)? = link else { return XCTFail("expected signedIn") }
        XCTAssertEqual(signedIn.email, "a@b.com")
        XCTAssertEqual(transport.paths.filter { $0 != "/v1/client/app" }, ["/v1/client/sign_in/magic_link/verify"])
    }
}

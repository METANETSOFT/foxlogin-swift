import Foundation
import XCTest
@testable import FoxLogin

// Contract 0.11 client calls, offline: sign-in with a username or email
// (`identifier`), `locate(username:)` and `sign_in.username` in the app info.

private func v11Session(region: String) -> [String: Any] {
    [
        "user": [
            "id": "usr_1", "region": region, "email": "a@b.com", "email_verified": true,
            "name": NSNull(), "country": region == "TR" ? "TR" : "DE", "status": "active",
            "labels": [String: String](), "created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": NSNull(),
        ] as [String: Any],
        "session_id": "ses_1",
        "access_token": "at1",
        "refresh_token": "rt1",
        "token_type": "Bearer",
        "expires_in": 600,
    ]
}

private func v11Config(username: Bool?) -> [String: Any] {
    var signIn: [String: Any] = ["password": true, "email_code": true]
    if let username { signIn["username"] = username }
    return [
        "id": "app_1", "name": "Demo", "region": "EU",
        "sign_in": signIn,
        "providers": ["google": ["enabled": false]],
        "user_fields": ["fields": [String: Any](), "custom": [Any]()] as [String: Any],
        "country_restriction": ["mode": "all", "countries": [String]()] as [String: Any],
        "regions": [
            "hosts": ["EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app"],
            "countries": ["TR": "TR"],
            "default": "EU",
        ] as [String: Any],
    ]
}

/// Answers `locate` with TR for `{username}` and EU for `{email}`.
private func v11Routes(username: Bool?) -> [String: MockRoute] {
    [
        "/v1/client/app": .response(status: 200, body: v11Config(username: username)),
        "/v1/client/locate": .handler { call in
            if call.bodyJSON["username"] != nil {
                return (200, ["region": "TR", "host": "https://tr.auth.foxlogin.app"], [:])
            }
            return (200, ["region": "EU", "host": "https://eu.auth.foxlogin.app"], [:])
        },
        "/v1/client/sign_in": .handler { call in
            (200, v11Session(region: call.host.hasPrefix("tr.") ? "TR" : "EU"), [:])
        },
    ]
}

final class V011Tests: XCTestCase {
    func testAppInfoExposesSignInUsername() async throws {
        let on = MockTransport(routes: v11Routes(username: true))
        let config = try await FoxLoginClient(publishableKey: "pk_live_eu_x", transport: on).getAppConfig()
        XCTAssertEqual(config.signIn.username, true)

        let old = MockTransport(routes: v11Routes(username: nil))
        let oldConfig = try await FoxLoginClient(publishableKey: "pk_live_eu_x", transport: old).getAppConfig()
        XCTAssertNil(oldConfig.signIn.username, "servers before 0.11 do not send it")
    }

    func testSignInWithAUsernameLocatesByUsernameAndSendsIdentifier() async throws {
        let transport = MockTransport(routes: v11Routes(username: true))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        let result = try await fox.signIn(identifier: "ece_k", password: "secret12")
        guard case .signedIn(let user) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.region, "TR")

        let calls = await transport.recorder.calls
        let locate = try XCTUnwrap(calls.first { $0.path == "/v1/client/locate" })
        XCTAssertEqual(locate.bodyJSON["username"] as? String, "ece_k")
        XCTAssertNil(locate.bodyJSON["email"])
        let signIn = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_in" })
        XCTAssertEqual(signIn.host, "tr.auth.foxlogin.app")
        XCTAssertEqual(signIn.bodyJSON["identifier"] as? String, "ece_k")
        XCTAssertEqual(signIn.bodyJSON["password"] as? String, "secret12")
        XCTAssertNil(signIn.bodyJSON["email"])
    }

    func testSignInWithAnEmailIdentifierLocatesByEmail() async throws {
        let transport = MockTransport(routes: v11Routes(username: true))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        _ = try await fox.signIn(identifier: "a@b.com", password: "secret12")

        let calls = await transport.recorder.calls
        let locate = try XCTUnwrap(calls.first { $0.path == "/v1/client/locate" })
        XCTAssertEqual(locate.bodyJSON["email"] as? String, "a@b.com")
        XCTAssertNil(locate.bodyJSON["username"])
        let signIn = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_in" })
        XCTAssertEqual(signIn.host, "eu.auth.foxlogin.app")
        XCTAssertEqual(signIn.bodyJSON["identifier"] as? String, "a@b.com")
    }

    func testIdentifierWithoutAtIsNotLocatedByUsernameWhenTheAppHasItOff() async throws {
        let transport = MockTransport(routes: v11Routes(username: false))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        _ = try await fox.signIn(identifier: "ece_k", password: "secret12")

        let calls = await transport.recorder.calls
        let locate = try XCTUnwrap(calls.first { $0.path == "/v1/client/locate" })
        XCTAssertNil(locate.bodyJSON["username"])
        XCTAssertEqual(locate.bodyJSON["email"] as? String, "ece_k")
    }

    func testSignInWithEmailStillSendsEmail() async throws {
        let transport = MockTransport(routes: v11Routes(username: true))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        _ = try await fox.signIn(email: "a@b.com", password: "secret12")

        let calls = await transport.recorder.calls
        let signIn = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_in" })
        XCTAssertEqual(signIn.bodyJSON["email"] as? String, "a@b.com")
        XCTAssertNil(signIn.bodyJSON["identifier"])
    }

    func testWrongUsernameAnswersInvalidCredentials() async throws {
        var routes = v11Routes(username: true)
        routes["/v1/client/sign_in"] = .response(status: 401, body: ["error": ["code": "invalid_credentials", "message": "Wrong username or password."]])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: MockTransport(routes: routes))
        do {
            _ = try await fox.signIn(identifier: "nobody", password: "x")
            XCTFail("expected invalid_credentials")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "invalid_credentials")
        }
    }

    func testLocateByUsername() async throws {
        let transport = MockTransport(routes: v11Routes(username: true))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        let located = try await fox.locate(username: "ece_k")
        XCTAssertEqual(located, LocatedRegion(region: "TR", host: "https://tr.auth.foxlogin.app"))

        let calls = await transport.recorder.calls
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls[0].method, "POST")
        XCTAssertEqual(calls[0].path, "/v1/client/locate")
        XCTAssertEqual(calls[0].bodyJSON["username"] as? String, "ece_k")
        XCTAssertEqual(calls[0].headers["x-fox-publishable-key"], "pk_live_eu_x")
    }
}

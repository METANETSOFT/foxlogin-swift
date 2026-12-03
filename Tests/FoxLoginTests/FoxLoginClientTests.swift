import XCTest
@testable import FoxLogin

private let testUser: [String: Any] = [
    "id": "usr_eu_1",
    "region": "EU",
    "email": "a@b.com",
    "email_verified": true,
    "name": NSNull(),
    "country": "DE",
    "status": "active",
    "labels": [String: String](),
    "created_at": "2026-12-02T00:00:00Z",
    "last_sign_in_at": NSNull(),
]

private func pair(_ n: Int) -> [String: Any] {
    [
        "session_id": "ses_1",
        "access_token": "at\(n)",
        "refresh_token": "rt\(n)",
        "token_type": "Bearer",
        "expires_in": 600,
    ]
}

private func merged(_ dicts: [String: Any]...) -> [String: Any] {
    dicts.reduce(into: [:]) { result, dict in
        for (key, value) in dict { result[key] = value }
    }
}

final class FoxLoginClientTests: XCTestCase {
    func testRegionComesFromThePublishableKey() throws {
        XCTAssertEqual(try regionFromPublishableKey("pk_live_tr_abc"), "tr")

        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x")
        XCTAssertEqual(fox.baseURL.absoluteString, "https://eu.auth.foxlogin.app")

        XCTAssertThrowsError(try regionFromPublishableKey("pk_live_abc")) { error in
            XCTAssertTrue(error is FoxLoginError)
        }
    }

    func testSignInStoresSessionAndSendsPublishableKey() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1))),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        var observedStates: [String] = []
        let stream = await fox.changes()
        let collectorTask = Task {
            for await state in stream {
                switch state {
                case .signedIn: observedStates.append("signed_in")
                case .signedOut: observedStates.append("signed_out")
                }
            }
        }

        let result = try await fox.signIn(email: "a@b.com", password: "pw")
        guard case .signedIn(let user) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.id, "usr_eu_1")

        let calls = await transport.recorder.calls
        XCTAssertEqual(calls.first?.headers["x-fox-publishable-key"], "pk_live_eu_x")

        let token = try await fox.getToken()
        XCTAssertEqual(token, "at1")

        // Give the AsyncStream a moment to deliver the yielded state, then stop collecting.
        try await Task.sleep(nanoseconds: 50_000_000)
        collectorTask.cancel()
        XCTAssertEqual(observedStates, ["signed_in"])
    }

    func testConcurrentGetTokenCallsShareOneRefresh() async throws {
        let counter = Counter()
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1), ["expires_in": 30])),
            "/v1/client/token": .handler { _ in
                try? await Task.sleep(nanoseconds: 20_000_000)
                let n = await counter.incrementAndGet()
                return (200, pair(n), [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "pw")

        async let t1 = fox.getToken()
        async let t2 = fox.getToken()
        async let t3 = fox.getToken()
        let tokens = try await [t1, t2, t3]

        XCTAssertEqual(tokens, ["at2", "at2", "at2"])
        let refreshCalls = await transport.recorder.count(path: "/v1/client/token")
        XCTAssertEqual(refreshCalls, 1)
    }

    func testInvalidRefreshTokenSignsOut() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1), ["expires_in": 1])),
            "/v1/client/token": .response(status: 401, body: ["error": ["code": "invalid_refresh_token", "message": "x"]]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "pw")

        let token = try await fox.getToken()
        XCTAssertNil(token)

        let state = await fox.state
        switch state {
        case .signedOut: break
        case .signedIn: XCTFail("expected signedOut")
        }
    }

    func testErrorsCarryCodeStatusAndRetryAfter() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(
                status: 429,
                body: ["error": ["code": "rate_limited", "message": "slow", "retryable": true]],
                headers: ["Retry-After": "60"]
            ),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_tr_x", storage: MemorySessionStorage(), transport: transport)

        do {
            _ = try await fox.signIn(email: "a@b.com", password: "pw")
            XCTFail("expected signIn to throw")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "rate_limited")
            XCTAssertEqual(error.retryAfter, 60)
            XCTAssertEqual(error.status, 429)
        }
    }

    func testPasswordlessAndResetCallsHitTheRightPathsAndStoreTheSession() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in/email_code": .response(status: 202, body: ["status": "code_sent"]),
            "/v1/client/sign_in/email_code/verify": .response(status: 200, body: merged(["user": testUser], pair(7))),
            "/v1/client/password_reset": .response(status: 202, body: ["status": "code_sent"]),
            "/v1/client/password_reset/confirm": .response(status: 200, body: merged(["user": testUser], pair(8))),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_tr_x", storage: MemorySessionStorage(), transport: transport)

        try await fox.sendSignInCode(email: "a@b.com")

        let signInResult = try await fox.signInWithCode(email: "a@b.com", code: "123456")
        guard case .signedIn = signInResult else { return XCTFail("expected signedIn") }
        let token7 = try await fox.getToken()
        XCTAssertEqual(token7, "at7")

        try await fox.startPasswordReset(email: "a@b.com")

        let resetResult = try await fox.confirmPasswordReset(email: "a@b.com", code: "654321", password: "new-password")
        guard case .signedIn = resetResult else { return XCTFail("expected signedIn") }
        let token8 = try await fox.getToken()
        XCTAssertEqual(token8, "at8")

        let calls = await transport.recorder.calls
        XCTAssertEqual(calls.first?.path, "/v1/client/sign_in/email_code")
    }

    func testMfaRequiredIsReturnedAndVerifyMfaFinishesTheSignIn() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: ["status": "mfa_required", "mfa_token": "mfa_abc"]),
            "/v1/client/sign_in/mfa": .handler { call in
                if call.bodyJSON["mfa_token"] as? String == "mfa_abc", call.bodyJSON["code"] as? String == "123456" {
                    return (200, merged(["user": testUser], pair(9)), [:])
                }
                return (401, ["error": ["code": "invalid_mfa_code", "message": "no"]], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        let result = try await fox.signIn(email: "a@b.com", password: "pw")
        guard case .mfaRequired(let mfaToken) = result else { return XCTFail("expected mfaRequired") }
        XCTAssertEqual(mfaToken, "mfa_abc")

        let state = await fox.state
        switch state {
        case .signedOut: break
        case .signedIn: XCTFail("expected signedOut before verifyMfa")
        }

        let user = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
        XCTAssertEqual(user.id, "usr_eu_1")
        let token9 = try await fox.getToken()
        XCTAssertEqual(token9, "at9")
    }

    func testGoogleStartURLRedirectParsingCodeExchangeAndCountryStep() async throws {
        var newUser = testUser
        newUser["country"] = "TR"
        newUser["profile"] = ["username": "ayse"] as [String: Any]
        let transport = MockTransport(routes: [
            "/v1/client/oauth/token": .handler { call in
                if call.bodyJSON["code"] as? String == "fx1" {
                    return (200, merged(["user": testUser], pair(7)), [:])
                }
                return (400, ["error": ["code": "invalid_code", "message": "no"]], [:])
            },
            "/v1/client/oauth/complete": .response(status: 200, body: merged(["user": newUser], pair(8))),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        XCTAssertEqual(
            fox.googleSignInURL(redirectURI: "myapp://auth", state: "s1", country: "TR").absoluteString,
            "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=myapp%3A%2F%2Fauth&state=s1&country=TR"
        )
        XCTAssertFalse(fox.googleSignInURL(redirectURI: "myapp://auth").absoluteString.contains("state="))

        XCTAssertNil(try parseGoogleRedirect(URL(string: "myapp://auth")!))
        XCTAssertThrowsError(try parseGoogleRedirect(URL(string: "myapp://auth?fox_code=fx1&state=other")!, expectedState: "s1")) { error in
            XCTAssertEqual((error as? FoxLoginError)?.code, "invalid_state")
        }
        let ok = try parseGoogleRedirect(URL(string: "myapp://auth?fox_code=fx1&state=s1")!, expectedState: "s1")
        guard case .code(let code, _)? = ok else { return XCTFail("expected .code") }
        let result = try await fox.exchangeGoogleCode(code)
        guard case .signedIn = result else { return XCTFail("expected signedIn") }
        let token7 = try await fox.getToken()
        XCTAssertEqual(token7, "at7")

        let country = try parseGoogleRedirect(URL(string: "myapp://auth?fox_status=country_required&fox_ticket=fxc_1")!)
        guard case .countryRequired(let ticket, _)? = country else { return XCTFail("expected .countryRequired") }
        let done = try await fox.completeGoogleSignUp(ticket: ticket, country: "TR")
        guard case .signedIn(let user) = done else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.country, "TR")
        XCTAssertEqual(user.profile?["username"], "ayse")

        let calls = await transport.recorder.calls
        XCTAssertEqual(calls[0].headers["x-fox-publishable-key"], "pk_live_eu_x")
        XCTAssertEqual(calls[1].bodyJSON["ticket"] as? String, "fxc_1")
        XCTAssertEqual(calls[1].bodyJSON["country"] as? String, "TR")

        XCTAssertEqual(
            try parseGoogleRedirect(URL(string: "myapp://auth?fox_error=access_denied")!),
            .error("access_denied", state: nil)
        )
    }

    func testAppConfigSignUpProfileAndFieldErrors() async throws {
        let appConfig: [String: Any] = [
            "id": "app_1", "name": "A", "region": "EU",
            "sign_in": ["password": true, "email_code": false],
            "providers": ["google": ["enabled": true]],
            "user_fields": [
                "fields": ["username": ["mode": "required", "editable": true]],
                "custom": [["key": "plan", "label": "Plan", "type": "select", "mode": "optional", "editable": true, "options": ["free", "pro"]]],
            ],
            "country_restriction": ["mode": "all", "countries": [String]()],
        ]
        let transport = MockTransport(routes: [
            "/v1/client/app": .response(status: 200, body: appConfig),
            "/v1/client/sign_up": .handler { call in
                let profile = call.bodyJSON["profile"] as? [String: Any]
                if profile?["username"] as? String == "ayse" {
                    return (202, ["status": "verification_sent"], [:])
                }
                return (409, ["error": ["code": "field_taken", "message": "Taken", "details": ["field": "username"]]], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        let app = try await fox.getAppConfig()
        XCTAssertFalse(app.signIn.emailCode)
        XCTAssertTrue(app.providers.google.enabled)
        XCTAssertEqual(app.fieldMode("username"), "required")
        XCTAssertEqual(app.fieldMode("plan"), "optional")
        XCTAssertEqual(app.fieldMode("phone"), "off")
        XCTAssertEqual(app.userFields.custom.first?.options, ["free", "pro"])

        try await fox.signUp(email: "a@b.com", password: "pw", country: "TR", profile: ["username": "ayse", "plan": "pro"])
        let calls = await transport.recorder.calls
        XCTAssertEqual(calls[0].path, "/v1/client/app")
        XCTAssertEqual(calls[0].headers["x-fox-publishable-key"], "pk_live_eu_x")
        XCTAssertEqual((calls[1].bodyJSON["profile"] as? [String: Any])?["plan"] as? String, "pro")

        do {
            try await fox.signUp(email: "b@b.com", password: "pw", country: "TR", profile: ["username": "taken"])
            XCTFail("expected FoxLoginError")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.status, 409)
            XCTAssertEqual(error.code, "field_taken")
            XCTAssertEqual(error.details["field"], "username")
        }
    }
}


private actor Counter {
    private var value = 1
    func incrementAndGet() -> Int {
        value += 1
        return value
    }
}

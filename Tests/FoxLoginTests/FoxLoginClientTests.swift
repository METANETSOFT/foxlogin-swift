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
        // Each address is located first (404 here: the single entry region is used).
        XCTAssertEqual(calls.first?.path, "/v1/client/locate")
        XCTAssertEqual(calls.first(where: { $0.path != "/v1/client/locate" })?.path, "/v1/client/sign_in/email_code")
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
        guard case .mfaRequired(let mfaToken, _) = result else { return XCTFail("expected mfaRequired") }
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
            fox.googleSignInURL(redirectURI: "myapp://auth", state: "s1", country: "TR", codeChallenge: "c1").absoluteString,
            "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=myapp%3A%2F%2Fauth&state=s1&code_challenge=c1&code_challenge_method=S256&country=TR"
        )
        XCTAssertTrue(fox.googleSignInURL(redirectURI: "myapp://auth").absoluteString.contains("code_challenge_method=S256"))

        XCTAssertNil(try parseGoogleRedirect(URL(string: "myapp://auth")!))
        XCTAssertThrowsError(try parseGoogleRedirect(URL(string: "myapp://auth?fox_code=fx1&state=other")!, expectedState: "s1")) { error in
            XCTAssertEqual((error as? FoxLoginError)?.code, "invalid_state")
        }
        let ok = try parseGoogleRedirect(URL(string: "myapp://auth?fox_code=fx1&state=s1&fox_region=tr")!, expectedState: "s1")
        guard case .code(let code, _, let region)? = ok else { return XCTFail("expected .code") }
        XCTAssertEqual(region, "tr")
        let result = try await fox.exchangeGoogleCode(code, region: region)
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
        let exchange = calls.first(where: { $0.path == "/v1/client/oauth/token" })
        XCTAssertEqual(exchange?.host, "tr.auth.foxlogin.app", "the code is exchanged at fox_region")
        let complete = calls.first(where: { $0.path == "/v1/client/oauth/complete" })
        XCTAssertEqual(complete?.bodyJSON["ticket"] as? String, "fxc_1")
        XCTAssertEqual(complete?.bodyJSON["country"] as? String, "TR")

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

    func testProfileReadAndUpdateWithTheAccessToken() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1))),
            "/v1/client/profile": .handler { call in
                var user = testUser
                if call.method == "PATCH" {
                    user["name"] = call.bodyJSON["name"] ?? NSNull()
                    user["profile"] = call.bodyJSON["profile"] ?? NSNull()
                } else {
                    user["profile"] = ["username": "a"] as [String: Any]
                }
                return (200, user, [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        do {
            _ = try await fox.getProfile()
            XCTFail("expected signed_out")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "signed_out")
            XCTAssertEqual(error.status, 401)
        }

        _ = try await fox.signIn(email: "a@b.com", password: "pw")
        let me = try await fox.getProfile()
        XCTAssertEqual(me.profile?["username"], "a")

        let updated = try await fox.updateProfile(name: "Ece", profile: ["username": "ece"])
        XCTAssertEqual(updated.name, "Ece")
        let stored = await fox.user
        XCTAssertEqual(stored?.profile?["username"], "ece")

        let calls = await transport.recorder.calls
        let last = calls.last
        XCTAssertEqual(last?.method, "PATCH")
        XCTAssertEqual(last?.path, "/v1/client/profile")
        XCTAssertEqual(last?.host, "eu.auth.foxlogin.app")
        XCTAssertEqual(last?.headers["authorization"], "Bearer at1")
        XCTAssertEqual(last?.bodyJSON["name"] as? String, "Ece")
    }

    func testMultiRegionSignUpGoesToTheCountrysRegionAndSignInToTheAddresssRegion() async throws {
        let transport = MockTransport(routes: regionRoutes(countries: ["TR": "TR"]))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        try await fox.signUp(email: "ayse@anka.com.tr", password: "correct horse battery", country: "tr")
        var calls = await transport.recorder.calls
        XCTAssertTrue(hits(calls, "tr.auth.foxlogin.app", "/v1/client/sign_up"))
        XCTAssertFalse(hits(calls, "eu.auth.foxlogin.app", "/v1/client/sign_up"), "never sent to the wrong region")
        let region = await fox.regionForCountry("tr")
        XCTAssertEqual(region, "TR")
        let other = await fox.regionForCountry("DE")
        XCTAssertEqual(other, "EU")

        _ = try await fox.verifySignUp(email: "ayse@anka.com.tr", code: "123456")
        let user = await fox.user
        XCTAssertEqual(user?.region, "TR")
        try await fox.refresh()
        await fox.signOut()
        calls = await transport.recorder.calls
        XCTAssertTrue(hits(calls, "tr.auth.foxlogin.app", "/v1/client/sign_up/verify"))
        XCTAssertTrue(hits(calls, "tr.auth.foxlogin.app", "/v1/client/token"), "refresh at the session's region")
        XCTAssertTrue(hits(calls, "tr.auth.foxlogin.app", "/v1/client/sign_out"))

        let freshTransport = MockTransport(routes: regionRoutes(countries: ["TR": "TR"]))
        let fresh = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: freshTransport)
        let result = try await fresh.signIn(email: "ayse@anka.com.tr", password: "correct horse battery")
        guard case .signedIn(let signedIn) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(signedIn.id, "usr_tr_1")
        let freshCalls = await freshTransport.recorder.calls
        XCTAssertTrue(hits(freshCalls, "eu.auth.foxlogin.app", "/v1/client/locate"))
        XCTAssertTrue(hits(freshCalls, "tr.auth.foxlogin.app", "/v1/client/sign_in"))
    }

    func testWrongRegionSignUpIsRetriedOnceAtTheAnsweredRegion() async throws {
        // The application maps no country to TR, so the sign-up starts at EU and is told to go to TR.
        let transport = MockTransport(routes: regionRoutes(countries: [:]))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        try await fox.signUp(email: "ayse@anka.com.tr", password: "correct horse battery", country: "TR")
        let calls = await transport.recorder.calls
        XCTAssertTrue(hits(calls, "eu.auth.foxlogin.app", "/v1/client/sign_up"))
        XCTAssertTrue(hits(calls, "tr.auth.foxlogin.app", "/v1/client/sign_up"))
        XCTAssertEqual(calls.filter { $0.path == "/v1/client/sign_up" }.count, 2)

        // A region host override wins over the host in the wrong_region answer.
        let overridden = MockTransport(routes: regionRoutes(countries: [:]))
        let local = try FoxLoginClient(
            publishableKey: "pk_live_eu_x",
            regionHosts: ["tr": URL(string: "http://localhost:8082/")!],
            storage: MemorySessionStorage(),
            transport: overridden
        )
        try await local.signUp(email: "ayse@anka.com.tr", password: "correct horse battery", country: "TR")
        _ = try await local.verifySignUp(email: "ayse@anka.com.tr", code: "123456")
        try await local.refresh()
        let localCalls = await overridden.recorder.calls
        XCTAssertTrue(hits(localCalls, "localhost", "/v1/client/sign_up"))
        XCTAssertTrue(hits(localCalls, "localhost", "/v1/client/sign_up/verify"))
        XCTAssertTrue(hits(localCalls, "localhost", "/v1/client/token"), "the session's region uses the override")
    }

    func testSignUpRejectsAMalformedEmailOrPhoneBeforeSending() async throws {
        let transport = MockTransport(routes: regionRoutes(countries: ["TR": "TR"]))
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        do {
            try await fox.signUp(email: "not-an-email", password: "xxxxxxxxxx", country: "DE")
            XCTFail("expected invalid_email")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_email")
            XCTAssertEqual(error.status, 0)
            XCTAssertEqual(error.details["field"], "email")
        }

        do {
            try await fox.signUp(email: "a@b.co", password: "xxxxxxxxxx", country: "DE", profile: ["phone": "0532 123"])
            XCTFail("expected invalid_field")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_field")
            XCTAssertEqual(error.status, 0)
            XCTAssertEqual(error.details["field"], "phone")
        }

        let signUps = await transport.recorder.count(path: "/v1/client/sign_up")
        XCTAssertEqual(signUps, 0, "nothing was sent")
    }

    func testTwoFactorRequiredByTheApplicationSetupAndEnableWithTheMfaTokenFinishTheSignIn() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: ["status": "mfa_setup_required", "mfa_token": "mfa_s1"]),
            "/v1/client/mfa/totp/setup": .handler { call in
                let ok = call.bodyJSON["mfa_token"] as? String == "mfa_s1" || call.headers["authorization"] == "Bearer at9"
                return (ok ? 200 : 401, ["secret": "ABC", "otpauth_url": "otpauth://totp/x"], [:])
            },
            "/v1/client/mfa/totp/enable": .handler { call in
                if call.bodyJSON["mfa_token"] as? String == "mfa_s1", call.bodyJSON["code"] as? String == "123456" {
                    return (200, merged(["recovery_codes": [String](), "user": testUser], pair(9)), [:])
                }
                return (400, ["error": ["code": "invalid_mfa_code", "message": "no"]], [:])
            },
            "/v1/client/mfa/totp/disable": .response(status: 204, body: nil),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", regionHosts: ["EU": URL(string: "https://eu.auth.foxlogin.app")!], storage: MemorySessionStorage(), transport: transport)

        // Signed out: the access-token form of the 2FA calls needs a session.
        do {
            try await fox.disableTotp(code: "000000")
            XCTFail("expected signed_out")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "signed_out")
            XCTAssertEqual(error.status, 401)
        }

        let result = try await fox.signIn(email: "a@b.com", password: "pw")
        XCTAssertEqual(result, .mfaSetupRequired(mfaToken: "mfa_s1"))
        let state = await fox.state
        XCTAssertEqual(state, .signedOut)

        let setup = try await fox.setupTotp(mfaToken: "mfa_s1")
        XCTAssertEqual(setup, TotpSetup(secret: "ABC", otpauthURL: "otpauth://totp/x"))
        let done = try await fox.enableTotp(code: "123456", mfaToken: "mfa_s1")
        XCTAssertEqual(done.recoveryCodes, [])
        XCTAssertEqual(done.user?.id, "usr_eu_1")
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at9")

        // Signed in: the same calls use the access token.
        try await fox.disableTotp(code: "654321")
        let calls = await transport.recorder.calls
        let disable = calls.first(where: { $0.path == "/v1/client/mfa/totp/disable" })
        XCTAssertEqual(disable?.headers["authorization"], "Bearer at9")
        XCTAssertEqual(disable?.bodyJSON["code"] as? String, "654321")
        XCTAssertNil(disable?.bodyJSON["mfa_token"])
        let setupCall = calls.first(where: { $0.path == "/v1/client/mfa/totp/setup" })
        XCTAssertNil(setupCall?.headers["authorization"], "the mfaToken form sends no bearer")
        XCTAssertEqual(setupCall?.host, "eu.auth.foxlogin.app")
    }

    func testGoogleProfileRequiredCarriesTheFieldsAndCompleteGoogleSignUpSendsThem() async throws {
        let adaUser = merged(testUser, ["profile": ["username": "ada"] as [String: Any]])
        let transport = MockTransport(routes: [
            "/v1/client/oauth/complete": .handler { call in
                if (call.bodyJSON["profile"] as? [String: Any])?["username"] as? String == "ada" {
                    return (200, merged(["user": adaUser], pair(5)), [:])
                }
                return (400, ["error": ["code": "missing_field", "message": "no"]], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        let redirect = try parseGoogleRedirect(URL(string: "https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE")!)
        XCTAssertEqual(redirect, .profileRequired(ticket: "fxc_2", fields: ["username", "phone"], country: "DE", state: nil))
        let noCountry = try parseGoogleRedirect(URL(string: "https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_3&fox_fields=")!)
        XCTAssertEqual(noCountry, .profileRequired(ticket: "fxc_3", fields: [], country: nil, state: nil))

        do {
            try await fox.completeGoogleSignUp(ticket: "fxc_2", profile: ["username": "ada", "phone": "0532"])
            XCTFail("expected invalid_field")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_field")
            XCTAssertEqual(error.details["field"], "phone")
        }
        let sentBefore = await transport.recorder.count(path: "/v1/client/oauth/complete")
        XCTAssertEqual(sentBefore, 0, "nothing was sent")

        let done = try await fox.completeGoogleSignUp(ticket: "fxc_2", profile: ["username": "ada", "phone": "+905321112233"])
        guard case .signedIn(let user) = done else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.profile?["username"], "ada")
        let calls = await transport.recorder.calls
        let complete = calls.first(where: { $0.path == "/v1/client/oauth/complete" })
        XCTAssertEqual(complete?.bodyJSON["ticket"] as? String, "fxc_2")
        XCTAssertNil(complete?.bodyJSON["country"], "country is optional")
    }

    func testCheckIpReadsTheIpCountryDecision() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/ip": .response(status: 200, body: ["country": "US", "sign_up_allowed": false, "sign_in_allowed": true, "ip_check": true]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        let ip = try await fox.checkIp()
        XCTAssertEqual(ip, IpCheck(country: "US", signUpAllowed: false, signInAllowed: true, ipCheck: true))
        let calls = await transport.recorder.calls
        XCTAssertEqual(calls.first?.method, "GET")
        XCTAssertEqual(calls.first?.headers["x-fox-publishable-key"], "pk_live_eu_x")
    }

    func testSmsSignInLocatesByPhoneSendsAndVerifies() async throws {
        let trSmsUser = merged(testUser, ["region": "TR"])
        let transport = MockTransport(routes: [
            "/v1/client/locate": .handler { call in
                if call.bodyJSON["phone"] as? String == "+905321234567" {
                    return (200, ["region": "TR", "host": "https://tr.auth.foxlogin.app"], [:])
                }
                return (200, [:], [:])
            },
            "/v1/client/sign_in/sms": .response(status: 202, body: ["status": "code_sent"]),
            "/v1/client/sign_in/sms/verify": .handler { call in
                if call.bodyJSON["code"] as? String == "123456" {
                    return (200, merged(["user": trSmsUser], pair(3)), [:])
                }
                return (400, ["error": ["code": "invalid_code", "message": "no"]], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        do {
            try await fox.sendSmsCode(phone: "0532")
            XCTFail("expected invalid_field")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_field")
            XCTAssertEqual(error.details["field"], "phone")
        }

        try await fox.sendSmsCode(phone: "+90 532 123 45 67")
        let result = try await fox.signInWithSms(phone: "+905321234567", code: "123456")
        guard case .signedIn = result else { return XCTFail("expected signedIn") }
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at3")

        let calls = await transport.recorder.calls
        let send = calls.first(where: { $0.path == "/v1/client/sign_in/sms" })
        XCTAssertEqual(send?.host, "tr.auth.foxlogin.app")
        XCTAssertEqual(send?.bodyJSON["phone"] as? String, "+905321234567", "the number is normalised")
        let verify = calls.first(where: { $0.path == "/v1/client/sign_in/sms/verify" })
        XCTAssertEqual(verify?.host, "tr.auth.foxlogin.app")
        XCTAssertEqual(calls.filter { $0.path == "/v1/client/locate" }.count, 1, "the phone's region is cached")
    }

    func testValidators() {
        XCTAssertTrue(isValidEmail("ayse@anka.com.tr"))
        XCTAssertFalse(isValidEmail("ayse@anka"))
        XCTAssertFalse(isValidEmail("a b@c.de"))
        XCTAssertFalse(isValidEmail("a@b..co"))
        XCTAssertEqual(normalizePhone("+90 (532) 123-45-67"), "+905321234567")
        XCTAssertNil(normalizePhone("0532 123 45 67"))
        XCTAssertFalse(isValidPhone("05321234567"), "needs + and the country code")
        XCTAssertTrue(isValidPhone("+1 415 555 2671"))
        XCTAssertTrue(isValidUsername("ece_k"))
        XCTAssertFalse(isValidUsername("ec"))
        XCTAssertFalse(isValidUsername("a@b"))
    }
}

private let trUser: [String: Any] = merged(testUser, ["id": "usr_tr_1", "region": "TR", "country": "TR"])

private func appConfigBody(countries: [String: String]) -> [String: Any] {
    [
        "id": "app_1", "name": "A", "region": "EU",
        "sign_in": ["password": true, "email_code": true],
        "providers": ["google": ["enabled": false]],
        "user_fields": ["fields": [String: Any](), "custom": [Any]()],
        "country_restriction": ["mode": "all", "countries": [String]()],
        "regions": [
            "hosts": ["EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app"],
            "countries": countries,
            "default": "EU",
        ] as [String: Any],
    ]
}

/// Two regions behind one mock: EU answers `wrong_region` to sign-ups and
/// does not know the TR user; `locate` sends `*.tr` addresses to TR.
private func regionRoutes(countries: [String: String]) -> [String: MockRoute] {
    let signedIn: @Sendable (RecordedCall) async -> (Int, [String: Any]?, [String: String]) = { call in
        if call.host.hasPrefix("eu.") {
            return (401, ["error": ["code": "invalid_credentials", "message": "x"]], [:])
        }
        return (200, merged(["user": trUser], pair(3)), [:])
    }
    return [
        "/v1/client/app": .response(status: 200, body: appConfigBody(countries: countries)),
        "/v1/client/sign_up": .handler { call in
            if call.host.hasPrefix("eu.") {
                return (409, ["error": ["code": "wrong_region", "message": "x", "details": ["region": "TR", "host": "https://tr.auth.foxlogin.app"]]], [:])
            }
            return (202, ["status": "verification_sent"], [:])
        },
        "/v1/client/sign_up/verify": .handler(signedIn),
        "/v1/client/sign_in": .handler(signedIn),
        "/v1/client/locate": .handler { call in
            let isTR = (call.bodyJSON["email"] as? String ?? "").hasSuffix(".tr")
            return (200, ["region": isTR ? "TR" : "EU", "host": isTR ? "https://tr.auth.foxlogin.app" : "https://eu.auth.foxlogin.app"], [:])
        },
        "/v1/client/token": .response(status: 200, body: pair(4)),
        "/v1/client/sign_out": .response(status: 204, body: nil),
    ]
}

private func hits(_ calls: [RecordedCall], _ host: String, _ path: String) -> Bool {
    calls.contains { $0.host == host && $0.path == path }
}

private actor Counter {
    private var value = 1
    func incrementAndGet() -> Int {
        value += 1
        return value
    }
}

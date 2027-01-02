import Crypto
import Foundation
import XCTest
@testable import FoxLogin

// Contract 0.10 client calls, offline: one MockTransport plays both regions
// (eu.auth.foxlogin.app and tr.auth.foxlogin.app); handlers look at the host.

private let euHost = "eu.auth.foxlogin.app"
private let trHost = "tr.auth.foxlogin.app"

private func v10User(region: String) -> [String: Any] {
    [
        "id": "usr_\(region.lowercased())_1",
        "region": region,
        "email": "a@b.com",
        "email_verified": true,
        "name": NSNull(),
        "country": region == "TR" ? "TR" : "DE",
        "status": "active",
        "labels": [String: String](),
        "created_at": "2026-12-10T00:00:00Z",
        "last_sign_in_at": NSNull(),
    ]
}

private func v10Session(region: String = "EU", sessionId: String = "ses_1", n: Int = 1) -> [String: Any] {
    [
        "user": v10User(region: region),
        "session_id": sessionId,
        "access_token": "at\(n)",
        "refresh_token": "rt\(n)",
        "token_type": "Bearer",
        "expires_in": 600,
    ]
}

private let v10Config: [String: Any] = [
    "id": "app_1", "name": "Demo", "region": "EU",
    "sign_in": ["password": true, "email_code": true, "magic_link": true],
    "sign_up": ["mode": "invitation_only"],
    "password_reset": ["method": "link"],
    "passkeys": ["enabled": true, "rp_id": "demo.example"] as [String: Any],
    "providers": [
        "google": ["enabled": true],
        "microsoft": ["enabled": false],
        "github": ["enabled": true],
        "apple": ["enabled": false],
    ],
    "user_fields": ["fields": [String: Any](), "custom": [Any]()] as [String: Any],
    "country_restriction": ["mode": "all", "countries": [String]()] as [String: Any],
    "regions": [
        "hosts": ["EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app"],
        "countries": ["TR": "TR"],
        "default": "EU",
    ] as [String: Any],
]

private let wrongRegion: (Int, [String: Any]?, [String: String]) = (
    409,
    ["error": ["code": "wrong_region", "message": "x", "details": ["region": "TR", "host": "https://tr.auth.foxlogin.app/"]] as [String: Any]],
    [:]
)

private func v10Routes(_ routes: [String: MockRoute]) -> [String: MockRoute] {
    var all = routes
    all["/v1/client/app"] = .response(status: 200, body: v10Config)
    return all
}

private func v10Client(_ transport: MockTransport, storage: SessionStorage = MemorySessionStorage()) throws -> FoxLoginClient {
    try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: storage, transport: transport)
}

/// The calls of `transport` without the `/v1/client/app` and `/v1/client/locate` lookups.
private func v10Calls(_ transport: MockTransport) async -> [RecordedCall] {
    let calls = await transport.recorder.calls
    return calls.filter { $0.path != "/v1/client/app" && $0.path != "/v1/client/locate" }
}

private func expectError(
    _ code: String,
    status: Int? = nil,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ body: () async throws -> Void
) async -> FoxLoginError? {
    do {
        try await body()
        XCTFail("expected \(code)", file: file, line: line)
        return nil
    } catch let error as FoxLoginError {
        XCTAssertEqual(error.code, code, file: file, line: line)
        if let status { XCTAssertEqual(error.status, status, file: file, line: line) }
        return error
    } catch {
        XCTFail("unexpected \(error)", file: file, line: line)
        return nil
    }
}

final class V010Tests: XCTestCase {
    func testAppConfigReadsThe010Settings() async throws {
        let fox = try v10Client(MockTransport(routes: v10Routes([:])))
        let config = try await fox.getAppConfig()
        XCTAssertEqual(config.signIn.magicLink, true)
        XCTAssertEqual(config.enabledProviders, ["google", "github"])
        XCTAssertEqual(config.signUpMode, "invitation_only")
        XCTAssertEqual(config.passwordResetMethod, "link")
        XCTAssertEqual(config.passkeys?.enabled, true)
        XCTAssertEqual(config.passkeys?.rpId, "demo.example")
    }

    func testSignUpInStepsFollowsWrongRegionAndKeepsTheHost() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/sign_up/start": .handler { call in
                if call.host == euHost { return wrongRegion }
                return (200, ["status": "verification_sent"], [:])
            },
            "/v1/client/sign_up/code": .response(status: 200, body: ["status": "code_valid"]),
            "/v1/client/sign_up/complete": .response(status: 200, body: [
                "status": "mfa_setup_required", "mfa_token": "mfa_1", "factors": ["totp", "sms"],
            ]),
        ]))
        let fox = try v10Client(transport)

        _ = await expectError("invalid_email", status: 0) {
            _ = try await fox.startSignUp(email: "nope", country: "DE")
        }

        let started = try await fox.startSignUp(email: "a@b.com", country: "DE")
        XCTAssertEqual(started, "verification_sent")
        let checked = try await fox.checkSignUpCode(email: "a@b.com", code: "123456")
        XCTAssertEqual(checked, "code_valid")
        let result = try await fox.completeSignUp(email: "a@b.com", code: "123456", password: "pw-long-enough", name: "Ece", profile: ["username": "ece"])
        XCTAssertEqual(result, .mfaSetupRequired(mfaToken: "mfa_1", factors: ["totp", "sms"]))

        let calls = await v10Calls(transport)
        XCTAssertEqual(calls.map { "\($0.host)\($0.path)" }, [
            "\(euHost)/v1/client/sign_up/start",
            "\(trHost)/v1/client/sign_up/start",
            "\(trHost)/v1/client/sign_up/code",
            "\(trHost)/v1/client/sign_up/complete",
        ])
        XCTAssertEqual(calls[1].bodyJSON["country"] as? String, "DE")
        XCTAssertEqual(calls[3].bodyJSON["password"] as? String, "pw-long-enough")
        XCTAssertEqual((calls[3].bodyJSON["profile"] as? [String: Any])?["username"] as? String, "ece")

        let phone = await expectError("invalid_field", status: 0) {
            _ = try await fox.completeSignUp(email: "a@b.com", code: "1", password: "p", profile: ["phone": "12"])
        }
        XCTAssertEqual(phone?.details["field"], "phone")
    }

    func testPasswordResetByLinkGoesToTheRegionInTheToken() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/password_reset": .response(status: 200, body: ["status": "link_sent"]),
            "/v1/client/password_reset/link/check": .response(status: 200, body: ["status": "valid"]),
            "/v1/client/password_reset/link/confirm": .response(status: 200, body: v10Session(region: "TR")),
        ]))
        let fox = try v10Client(transport)

        let sent = try await fox.startPasswordReset(email: "a@b.com", redirectURL: "https://app.example/reset")
        XCTAssertEqual(sent, "link_sent")
        let valid = try await fox.checkPasswordResetLink(token: "prt_tr_abc")
        XCTAssertEqual(valid, "valid")
        let result = try await fox.confirmPasswordResetLink(token: "prt_tr_abc", password: "new-password")
        guard case .signedIn(let user) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.region, "TR")

        let calls = await v10Calls(transport)
        XCTAssertEqual(calls[0].bodyJSON["redirect_url"] as? String, "https://app.example/reset")
        XCTAssertEqual(calls[1].host, trHost)
        XCTAssertEqual(calls[2].host, trHost)
        XCTAssertEqual(calls[2].bodyJSON["token"] as? String, "prt_tr_abc")
    }

    func testStepUpReplacesTheAccessTokenAndKeepsTheRefreshToken() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": .response(status: 200, body: v10Session()),
            "/v1/client/step_up": .response(status: 200, body: [
                "session_id": "ses_1", "access_token": "at_fresh", "expires_in": 600,
                "auth_time": 1_765_400_000, "amr": ["pwd", "otp"], "mfa": true,
            ]),
            "/v1/client/token": .response(status: 200, body: [
                "session_id": "ses_1", "access_token": "at2", "refresh_token": "rt2", "token_type": "Bearer", "expires_in": 600,
            ]),
        ]))
        let fox = try v10Client(transport)

        _ = await expectError("signed_out", status: 401) { _ = try await fox.stepUp(password: "pw") }
        try await fox.signIn(email: "a@b.com", password: "pw")

        _ = await expectError("invalid_field", status: 0) { _ = try await fox.stepUp() }
        let both = await expectError("invalid_field") { _ = try await fox.stepUp(password: "pw", code: "123456") }
        XCTAssertEqual(both?.details["field"], "code")

        let r = try await fox.stepUp(code: "123456")
        XCTAssertEqual(r, StepUpResult(authTime: 1_765_400_000, amr: ["pwd", "otp"], mfa: true))
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at_fresh")

        try await fox.refresh()
        let calls = await v10Calls(transport)
        let stepUp = calls.first { $0.path == "/v1/client/step_up" }
        XCTAssertEqual(stepUp?.headers["authorization"], "Bearer at1")
        XCTAssertEqual(stepUp?.headers["x-fox-publishable-key"], "pk_live_eu_x")
        XCTAssertEqual(stepUp?.bodyJSON["code"] as? String, "123456")
        XCTAssertNil(stepUp?.bodyJSON["password"])
        let refresh = calls.first { $0.path == "/v1/client/token" }
        XCTAssertEqual(refresh?.bodyJSON["refresh_token"] as? String, "rt1")
    }

    func testInvitationsLookupAtTheTokenRegionAndAcceptFollowsWrongRegion() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/invitations/lookup": .response(status: 200, body: [
                "status": "pending",
                "application": ["id": "app_1", "name": "Demo"],
                "email": "new@b.com",
                "country": "TR",
                "name": "Ece",
                "profile": ["username": "ece"],
                "inviter_name": "Ali",
                "labels": ["team": ["a", "b"], "plan": "pro"] as [String: Any],
                "redirect_url": "https://app.example/join",
                "expires_at": "2026-12-17T00:00:00Z",
                "password": ["allowed": true, "required": false],
                "user_fields": [
                    "fields": ["username": ["mode": "required", "editable": true] as [String: Any]],
                    "custom": [Any](),
                ] as [String: Any],
            ]),
            "/v1/client/invitations/accept": .handler { call in
                if call.host == euHost { return wrongRegion }
                return (200, v10Session(region: "TR"), [:])
            },
        ]))
        let fox = try v10Client(transport)

        let info = try await fox.lookupInvitation(token: "fit_tr_abc")
        XCTAssertEqual(info.application.name, "Demo")
        XCTAssertEqual(info.inviterName, "Ali")
        XCTAssertEqual(info.labels["team"], ["a", "b"])
        XCTAssertEqual(info.labels["plan"], "pro")
        XCTAssertEqual(info.password.allowed, true)
        XCTAssertEqual(info.password.required, false)
        XCTAssertEqual(info.userFields?.fields["username"]?.mode, "required")

        let result = try await fox.acceptInvitation(token: "fit_abc", password: "pw-long-enough", name: "Ece")
        guard case .signedIn = result else { return XCTFail("expected signedIn") }

        let calls = await v10Calls(transport)
        XCTAssertEqual(calls.map { "\($0.host)\($0.path)" }, [
            "\(trHost)/v1/client/invitations/lookup",
            "\(euHost)/v1/client/invitations/accept",
            "\(trHost)/v1/client/invitations/accept",
        ])
        XCTAssertEqual(calls[2].bodyJSON["password"] as? String, "pw-long-enough")
    }

    func testSocialProvidersAndTheRedirectHandler() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/sign_in/magic_link/verify": .response(status: 200, body: v10Session(region: "TR")),
            "/v1/client/oauth/token": .response(status: 200, body: ["status": "mfa_required", "mfa_token": "mfa_2"]),
        ]))
        let fox = try v10Client(transport)

        let url = try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth", state: "s1")
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(url.path, "/v1/oauth/github/start")
        XCTAssertEqual(items.first { $0.name == "redirect_uri" }?.value, "myapp://auth")
        XCTAssertEqual(items.first { $0.name == "state" }?.value, "s1")
        XCTAssertEqual(fox.googleSignInURL(redirectURI: "myapp://auth").path, "/v1/oauth/google/start")
        do {
            _ = try fox.oauthSignInURL(provider: "facebook", redirectURI: "x")
            XCTFail("expected invalid_provider")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_provider")
            XCTAssertEqual(error.status, 0)
            XCTAssertEqual(error.details["field"], "provider")
        }

        // Sign-in links carry no state: expectedState is not checked for them. (The PKCE verifier
        // binds a link to the client that asked for it; see MagicLinkTests.)
        let magic = try await fox.handleRedirect(URL(string: "myapp://auth?fox_magic=mlt_1&fox_region=tr")!, expectedState: "whatever")
        guard case .completed(.signedIn(let user))? = magic else { return XCTFail("expected completed") }
        XCTAssertEqual(user.region, "TR")

        let code = try await fox.handleRedirect(URL(string: "myapp://auth?fox_code=c1&fox_region=tr&state=s1")!, expectedState: "s1")
        XCTAssertEqual(code, .completed(.mfaRequired(mfaToken: "mfa_2")))

        let profile = try await fox.handleRedirect(URL(string: "myapp://auth?fox_status=profile_required&fox_ticket=t1&fox_fields=username,phone&state=s1")!, expectedState: "s1")
        XCTAssertEqual(profile, .profileRequired(ticket: "t1", fields: ["username", "phone"], country: nil))
        let country = try await fox.handleRedirect(URL(string: "myapp://auth?fox_status=country_required&fox_ticket=t2&state=s1")!, expectedState: "s1")
        XCTAssertEqual(country, .countryRequired(ticket: "t2"))
        let none = try await fox.handleRedirect(URL(string: "myapp://auth?x=1")!)
        XCTAssertNil(none)

        let denied = await expectError("access_denied", status: 400) {
            _ = try await fox.handleRedirect(URL(string: "myapp://auth?fox_error=access_denied")!)
        }
        XCTAssertEqual(denied?.message, "The sign-in did not finish (access_denied).")
        XCTAssertEqual(denied?.retryable, false)
        let serverError = await expectError("server_error") {
            _ = try await fox.handleRedirect(URL(string: "myapp://auth?fox_error=server_error")!)
        }
        XCTAssertEqual(serverError?.retryable, true)
        _ = await expectError("invalid_state") {
            _ = try await fox.handleRedirect(URL(string: "myapp://auth?fox_code=c&state=other")!, expectedState: "s1")
        }

        let calls = await v10Calls(transport)
        XCTAssertEqual(calls[0].host, trHost)
        XCTAssertEqual(calls[0].bodyJSON["token"] as? String, "mlt_1")
        XCTAssertEqual(calls[1].host, trHost)
    }

    func testMagicLinkIsSentAtTheRegionOfTheAddress() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/locate": .response(status: 200, body: ["region": "TR", "host": "https://tr.auth.foxlogin.app"]),
            "/v1/client/sign_in/magic_link": .response(status: 200, body: ["status": "link_sent"]),
        ]))
        let fox = try v10Client(transport)
        let sent = try await fox.sendMagicLink(email: "a@b.com", redirectURI: "myapp://auth")
        XCTAssertEqual(sent, "link_sent")
        let calls = await v10Calls(transport)
        XCTAssertEqual(calls.single?.host, trHost)
        XCTAssertEqual(calls.single?.bodyJSON["redirect_uri"] as? String, "myapp://auth")
        XCTAssertEqual((calls.single?.bodyJSON["code_challenge"] as? String)?.count, 43)
    }

    func testSmsTwoFactorDuringSignInAndForTheSignedInUser() async throws {
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/locate": .response(status: 200, body: ["region": "TR", "host": "https://tr.auth.foxlogin.app"]),
            "/v1/client/sign_in": .handler { call in
                if call.bodyJSON["password"] as? String == "setup" {
                    return (200, ["status": "mfa_setup_required", "mfa_token": "mfa_s", "factors": ["totp", "sms"]], [:])
                }
                return (200, ["status": "mfa_required", "mfa_token": "mfa_r", "factors": ["totp", "sms", "passkey"]], [:])
            },
            "/v1/client/sign_in/mfa/sms": .response(status: 200, body: ["status": "code_sent"]),
            "/v1/client/sign_in/mfa": .response(status: 200, body: v10Session(region: "TR")),
            "/v1/client/sign_out": .response(status: 204, body: nil),
            "/v1/client/mfa/sms/setup": .response(status: 200, body: ["status": "code_sent"]),
            "/v1/client/mfa/sms/enable": .handler { call in
                var body: [String: Any] = ["factor": "sms", "phone": "+905321234567"]
                if call.bodyJSON["mfa_token"] != nil {
                    for (key, value) in v10Session(region: "TR", n: 5) { body[key] = value }
                }
                return (200, body, [:])
            },
            "/v1/client/mfa/sms/send": .response(status: 200, body: ["status": "code_sent"]),
            "/v1/client/mfa/sms/remove": .response(status: 204, body: nil),
        ]))
        let fox = try v10Client(transport)

        let first = try await fox.signIn(email: "a@b.com", password: "pw")
        XCTAssertEqual(first, .mfaRequired(mfaToken: "mfa_r", factors: ["totp", "sms", "passkey"]))
        let sent = try await fox.sendMfaSmsCode(mfaToken: "mfa_r")
        XCTAssertEqual(sent, "code_sent")
        let user = try await fox.verifyMfa(mfaToken: "mfa_r", code: "123456", factor: "sms")
        XCTAssertEqual(user.region, "TR")
        await fox.signOut()

        let second = try await fox.signIn(email: "a@b.com", password: "setup")
        guard case .mfaSetupRequired(let mfaToken, _) = second else { return XCTFail("expected mfaSetupRequired") }
        _ = await expectError("invalid_field", status: 0) {
            _ = try await fox.setupSmsMfa(phone: "12", mfaToken: mfaToken)
        }
        let setup = try await fox.setupSmsMfa(phone: "+90 532 123 45 67", mfaToken: mfaToken)
        XCTAssertEqual(setup, "code_sent")
        let enabled = try await fox.enableSmsMfa(code: "654321", mfaToken: mfaToken)
        XCTAssertEqual(enabled.phone, "+905321234567")
        XCTAssertEqual(enabled.user?.region, "TR")
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at5")

        let fresh = try await fox.sendSmsMfaCode()
        XCTAssertEqual(fresh, "code_sent")
        try await fox.removeSmsMfa(code: "111111")

        let calls = await v10Calls(transport)
        let verify = calls.first { $0.path == "/v1/client/sign_in/mfa" }
        XCTAssertEqual(verify?.host, trHost)
        XCTAssertEqual(verify?.bodyJSON["factor"] as? String, "sms")
        let smsSetup = calls.first { $0.path == "/v1/client/mfa/sms/setup" }
        XCTAssertEqual(smsSetup?.bodyJSON["phone"] as? String, "+905321234567")
        XCTAssertEqual(smsSetup?.bodyJSON["mfa_token"] as? String, "mfa_s")
        let remove = calls.first { $0.path == "/v1/client/mfa/sms/remove" }
        XCTAssertEqual(remove?.host, trHost)
        XCTAssertEqual(remove?.headers["authorization"], "Bearer at5")
        XCTAssertEqual(remove?.bodyJSON["code"] as? String, "111111")
    }

    func testPasskeysRegisterListRenameDeleteSignInAndSecondFactor() async throws {
        let challenge: [String: Any] = [
            "passkey_token": "pkt_1",
            "options": ["publicKey": ["challenge": "abc", "rpId": "demo.example"]],
            "expires_in": 300,
        ]
        let passkey: [String: Any] = [
            "id": "pk_1", "name": "Phone", "backed_up": true,
            "created_at": "2026-12-10T00:00:00Z", "last_used_at": NSNull(),
        ]
        let transport = MockTransport(routes: v10Routes([
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": .response(status: 200, body: v10Session()),
            "/v1/client/sign_out": .response(status: 204, body: nil),
            "/v1/client/passkeys/register/start": .response(status: 200, body: challenge),
            "/v1/client/passkeys/register/finish": .response(status: 200, body: passkey),
            "/v1/client/passkeys": .response(status: 200, body: ["data": [passkey]]),
            "/v1/client/passkeys/pk 1": .handler { call in
                if call.method == "PATCH" {
                    return (200, ["id": "pk 1", "name": "Laptop"], [:])
                }
                return (204, nil, [:])
            },
            "/v1/client/sign_in/passkey": .response(status: 200, body: challenge),
            "/v1/client/sign_in/passkey/verify": .response(status: 200, body: ["status": "mfa_required", "mfa_token": "mfa_p", "factors": ["passkey"]]),
            "/v1/client/sign_in/mfa/passkey": .response(status: 200, body: challenge),
            "/v1/client/sign_in/mfa/passkey/verify": .response(status: 200, body: v10Session(n: 3)),
        ]))
        let fox = try v10Client(transport)
        try await fox.signIn(email: "a@b.com", password: "pw")

        let start = try await fox.startPasskeyRegistration()
        XCTAssertEqual(start.passkeyToken, "pkt_1")
        XCTAssertEqual(start.expiresIn, 300)
        XCTAssertEqual(start.options["publicKey"], ["challenge": "abc", "rpId": "demo.example"])

        let credential: [String: JSONValue] = ["id": "cred", "type": "public-key", "response": ["clientDataJSON": "x"]]
        let saved = try await fox.finishPasskeyRegistration(passkeyToken: "pkt_1", credential: credential, name: "Phone")
        XCTAssertEqual(saved.backedUp, true)
        let list = try await fox.listPasskeys()
        XCTAssertEqual(list.map(\.id), ["pk_1"])
        let renamed = try await fox.renamePasskey(id: "pk 1", name: "Laptop")
        XCTAssertEqual(renamed.name, "Laptop")
        XCTAssertEqual(renamed.backedUp, false)
        try await fox.deletePasskey(id: "pk 1")

        await fox.signOut()
        let signIn = try await fox.startPasskeySignIn()
        XCTAssertEqual(signIn.passkeyToken, "pkt_1")
        let step = try await fox.finishPasskeySignIn(passkeyToken: "pkt_1", credential: credential)
        XCTAssertEqual(step, .mfaRequired(mfaToken: "mfa_p", factors: ["passkey"]))
        _ = try await fox.startPasskeyMfa(mfaToken: "mfa_p")
        let user = try await fox.finishPasskeyMfa(mfaToken: "mfa_p", passkeyToken: "pkt_1", credential: credential)
        XCTAssertEqual(user.id, "usr_eu_1")
        let token = try await fox.getToken()
        XCTAssertEqual(token, "at3")

        let calls = await v10Calls(transport)
        let registerStart = calls.first { $0.path == "/v1/client/passkeys/register/start" }
        XCTAssertEqual(registerStart?.method, "POST")
        XCTAssertEqual(registerStart?.headers["authorization"], "Bearer at1")
        let finish = calls.first { $0.path == "/v1/client/passkeys/register/finish" }
        XCTAssertEqual(finish?.bodyJSON["passkey_token"] as? String, "pkt_1")
        XCTAssertEqual(finish?.bodyJSON["name"] as? String, "Phone")
        XCTAssertEqual((finish?.bodyJSON["credential"] as? [String: Any])?["type"] as? String, "public-key")
        XCTAssertEqual(calls.filter { $0.path == "/v1/client/passkeys/pk 1" }.map(\.method), ["PATCH", "DELETE"])
        let passkeySignIn = calls.first { $0.path == "/v1/client/sign_in/passkey" }
        XCTAssertEqual(passkeySignIn?.method, "POST")
        XCTAssertNil(passkeySignIn?.headers["authorization"])
        XCTAssertEqual(passkeySignIn?.headers["x-fox-publishable-key"], "pk_live_eu_x")
        let mfaVerify = calls.first { $0.path == "/v1/client/sign_in/mfa/passkey/verify" }
        XCTAssertEqual(mfaVerify?.bodyJSON["mfa_token"] as? String, "mfa_p")
    }

    func testHostedPagesPkceUrlStateCheckExchangeAndSignOutUrl() async throws {
        let pkce = FoxLoginClient.createPkce()
        XCTAssertEqual(pkce.verifier.count, 43)
        XCTAssertNil(pkce.verifier.range(of: "[^A-Za-z0-9_-]", options: .regularExpression))
        let expected = Data(SHA256.hash(data: Data(pkce.verifier.utf8))).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(pkce.challenge, expected)
        XCTAssertNotEqual(FoxLoginClient.createPkce().verifier, pkce.verifier)

        let transport = MockTransport(routes: v10Routes([
            "/v1/client/hosted/token": .response(status: 200, body: v10Session(region: "TR", sessionId: "ses_tr_9")),
        ]))
        let storage = MemorySessionStorage()
        let fox = try v10Client(transport, storage: storage)

        let url = try fox.hostedSignInURL(redirectURI: "myapp://auth", state: "st", codeChallenge: pkce.challenge, page: "sign-up", locale: "tr")
        XCTAssertEqual(url.host, euHost)
        XCTAssertEqual(url.path, "/hosted/sign-up")
        var query: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] { query[item.name] = item.value }
        XCTAssertEqual(query, [
            "publishable_key": "pk_live_eu_x",
            "redirect_uri": "myapp://auth",
            "state": "st",
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            "locale": "tr",
        ])
        XCTAssertThrowsError(try fox.hostedSignInURL(redirectURI: "x", state: "s", codeChallenge: "c", page: "admin"))
        XCTAssertThrowsError(try fox.hostedSignInURL(redirectURI: "x", state: "", codeChallenge: "c"))

        let signedOutURL = await fox.hostedSignOutURL(redirectURI: "myapp://out")
        XCTAssertNil(signedOutURL)
        let noCode = try await fox.handleHostedRedirect(URL(string: "myapp://auth?state=st")!, state: "st", codeVerifier: pkce.verifier, redirectURI: "myapp://auth")
        XCTAssertNil(noCode)
        _ = await expectError("invalid_state", status: 400) {
            _ = try await fox.handleHostedRedirect(URL(string: "myapp://auth?code=c1&state=other&fox_region=tr")!, state: "st", codeVerifier: pkce.verifier, redirectURI: "myapp://auth")
        }
        let before = await v10Calls(transport)
        XCTAssertTrue(before.isEmpty, "nothing was sent")

        let result = try await fox.handleHostedRedirect(URL(string: "myapp://auth?code=c1&state=st&fox_region=tr")!, state: "st", codeVerifier: pkce.verifier, redirectURI: "myapp://auth")
        guard case .signedIn(let user)? = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.region, "TR")
        let calls = await v10Calls(transport)
        XCTAssertEqual(calls.single?.host, trHost)
        XCTAssertEqual(calls.single?.bodyJSON["code"] as? String, "c1")
        XCTAssertEqual(calls.single?.bodyJSON["code_verifier"] as? String, pkce.verifier)
        XCTAssertEqual(calls.single?.bodyJSON["redirect_uri"] as? String, "myapp://auth")

        let out = await fox.hostedSignOutURL(redirectURI: "myapp://out", state: "s2")
        XCTAssertEqual(out?.host, trHost)
        XCTAssertEqual(out?.path, "/hosted/sign-out")
        let outItems = out.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        XCTAssertEqual(outItems.first { $0.name == "session_id" }?.value, "ses_tr_9")
        XCTAssertEqual(outItems.first { $0.name == "state" }?.value, "s2")

        // The session id survives a restart.
        let restarted = try v10Client(MockTransport(routes: v10Routes([:])), storage: storage)
        let again = await restarted.hostedSignOutURL(redirectURI: "myapp://out")
        let againItems = again.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        XCTAssertEqual(againItems.first { $0.name == "session_id" }?.value, "ses_tr_9")
    }
}

private extension Array {
    /// The only element, or `nil` when there are none or several.
    var single: Element? { count == 1 ? first : nil }
}

import Foundation
import XCTest
@testable import FoxLogin

// Flexible sign-in identifiers, offline: nullable email, phone/username on the user, the
// requirements outcome, sign-up with any identifier, guest sign-up, sign-in codes, the
// identifier change flow and the error codes.

private func idUser(email: Any = NSNull(), phone: Any = NSNull(), username: Any = NSNull()) -> [String: Any] {
    [
        "id": "usr_1", "region": "EU", "email": email, "email_verified": false,
        "phone": phone, "phone_verified": !(phone is NSNull), "username": username,
        "name": NSNull(), "country": "DE", "status": "active",
        "labels": [String: String](), "profile": [String: String](),
        "created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": NSNull(),
    ]
}

private func idSession(_ user: [String: Any] = idUser(username: "ece")) -> [String: Any] {
    [
        "user": user, "session_id": "ses_1", "access_token": "full-at", "refresh_token": "rt1",
        "token_type": "Bearer", "expires_in": 600,
    ]
}

private func requirementsOutcome() -> [String: Any] {
    [
        "user": idUser(username: "ece"),
        "session_id": "ses_r", "access_token": "req-at", "refresh_token": "rt_r", "token_type": "Bearer",
        "expires_in": 600, "status": "requirements",
        "requirements": ["data_required", "verification_required"],
        "details": [
            "fields": ["name"], "identifiers": ["email"],
            "verify": [["id": "idn_1", "kind": "phone", "value": "+905321234567"]],
        ] as [String: Any],
        "requirements_token": "req-at",
    ]
}

private func idConfig() -> [String: Any] {
    [
        "id": "app_1", "name": "Demo", "region": "EU",
        "sign_in": ["password": true, "email_code": true, "username": true, "sms": true],
        "providers": ["google": ["enabled": false]],
        "user_fields": [
            "fields": [
                "email": ["mode": "on", "editable": true],
                "username": ["mode": "required", "editable": true],
            ],
            "custom": [["key": "team", "label": "Team", "type": "text", "mode": "off", "editable": true, "off_since": "2026-11-01T00:00:00Z"]],
        ] as [String: Any],
        "identifiers": ["email": "optional", "phone": "off", "username": "required", "guest": true, "default_calling_code": "90"] as [String: Any],
        "country_restriction": ["mode": "all", "countries": [String]()] as [String: Any],
    ]
}

final class IdentifiersTests: XCTestCase {
    func testAUserWithoutEmailDecodes() throws {
        let data = try JSONSerialization.data(withJSONObject: idUser(phone: "+905321234567", username: "ece"))
        let user = try JSONDecoder().decode(FoxUser.self, from: data)
        XCTAssertNil(user.email)
        XCTAssertFalse(user.emailVerified)
        XCTAssertEqual(user.phone, "+905321234567")
        XCTAssertTrue(user.phoneVerified)
        XCTAssertEqual(user.username, "ece")
        XCTAssertNil(user.identifiers)

        var withIds = idUser(email: "a@b.com")
        withIds["identifiers"] = [
            ["id": "idn_1", "kind": "email", "value": "a@b.com", "verified": true, "verified_at": "2026-12-13T00:00:00Z",
             "primary": true, "source": "user", "state": "active", "created_at": "2026-12-13T00:00:00Z"],
        ]
        withIds["frozen"] = false
        let full = try JSONDecoder().decode(FoxUser.self, from: JSONSerialization.data(withJSONObject: withIds))
        XCTAssertEqual(full.identifiers?.first?.kind, "email")
        XCTAssertEqual(full.identifiers?.first?.primary, true)
        XCTAssertEqual(full.identifiers?.first?.source, "user")
        XCTAssertEqual(full.frozen, false)

        // A user stored by an older version (no phone fields) still reads.
        let old = #"{"id":"usr_1","region":"EU","email":"a@b.com","email_verified":true,"name":null,"country":"DE","status":"active","labels":{},"created_at":"x","last_sign_in_at":null}"#
        let oldUser = try JSONDecoder().decode(FoxUser.self, from: Data(old.utf8))
        XCTAssertEqual(oldUser.email, "a@b.com")
        XCTAssertFalse(oldUser.phoneVerified)
        XCTAssertEqual(try JSONDecoder().decode(FoxUser.self, from: JSONEncoder().encode(full)), full)
    }

    func testAppConfigReadsIdentifiersAndFieldModes() async throws {
        let transport = MockTransport(routes: ["/v1/client/app": .response(status: 200, body: idConfig())])
        let config = try await FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport).getAppConfig()
        XCTAssertEqual(config.identifiers?.username, "required")
        XCTAssertEqual(config.identifiers?.guest, true)
        XCTAssertEqual(config.identifiers?.defaultCallingCode, "90")
        XCTAssertEqual(config.identifierMode("phone"), "off")
        XCTAssertEqual(config.fieldMode("email"), "optional", "`on` is read as optional")
        XCTAssertEqual(config.userFields.custom.first?.offSince, "2026-11-01T00:00:00Z")
        XCTAssertEqual(config.signIn.sms, true)
    }

    func testARequirementsOutcomeIsNotStoredAsASession() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": .response(status: 200, body: requirementsOutcome()),
            "/v1/client/profile": .response(status: 200, body: idUser(username: "ece")),
            "/v1/client/requirements/complete": .response(status: 200, body: idSession()),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        let result = try await fox.signIn(email: "a@b.com", password: "secret12")
        guard case .requirements(let owed) = result else { return XCTFail("expected requirements, got \(result)") }
        XCTAssertEqual(owed.requirements, ["data_required", "verification_required"])
        XCTAssertEqual(owed.fields, ["name"])
        XCTAssertEqual(owed.identifiers, ["email"])
        XCTAssertEqual(owed.verify.first?.kind, "phone")
        XCTAssertEqual(owed.requirementsToken, "req-at")
        let signedIn = await fox.user
        XCTAssertNil(signedIn, "a restricted sign-in is not a session")
        let token = await fox.requirementsToken
        XCTAssertEqual(token, "req-at")
        let none = try await fox.getToken()
        XCTAssertNil(none)

        // The profile works with the requirements token.
        _ = try await fox.getProfile()
        var calls = await transport.recorder.calls
        let profile = try XCTUnwrap(calls.last { $0.path == "/v1/client/profile" })
        XCTAssertEqual(profile.headers["authorization"], "Bearer req-at")

        let done = try await fox.completeRequirements()
        guard case .signedIn = done else { return XCTFail("expected signedIn") }
        calls = await transport.recorder.calls
        let complete = try XCTUnwrap(calls.last { $0.path == "/v1/client/requirements/complete" })
        XCTAssertEqual(complete.method, "POST")
        XCTAssertEqual(complete.headers["authorization"], "Bearer req-at")
        let after = await fox.requirementsToken
        XCTAssertNil(after)
        let full = try await fox.getToken()
        XCTAssertEqual(full, "full-at")
    }

    func testVerifyMfaThrowsRequirementsPending() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in/mfa": .response(status: 200, body: requirementsOutcome()),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        do {
            _ = try await fox.verifyMfa(mfaToken: "mfa_1", code: "123456")
            XCTFail("expected requirements_pending")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.status, 403)
            XCTAssertEqual(error.code, FoxLoginErrorCode.requirementsPending)
            XCTAssertEqual(error.details["requirements_token"], .string("req-at"))
        }
        let user = await fox.user
        XCTAssertNil(user)
        let token = await fox.requirementsToken
        XCTAssertEqual(token, "req-at")
    }

    func testSignUpWithAPhoneSendsACodeAndUsernameOnlySignsIn() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_up": .handler { call in
                if call.bodyJSON["phone"] != nil {
                    return (202, ["status": "verification_sent", "channel": "phone"], [:])
                }
                return (200, idSession(), [:])
            },
            "/v1/client/sign_up/verify": .response(status: 200, body: idSession(idUser(phone: "+905321234567"))),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        let sent = try await fox.signUp(SignUpInput(phone: "+90 532 123 45 67", password: "secret12", country: "DE"))
        XCTAssertEqual(sent, .verificationSent(channel: "phone"))
        let verified = try await fox.verifySignUp(.phone("+905321234567"), code: "123456")
        guard case .signedIn(let user) = verified else { return XCTFail("expected signedIn") }
        XCTAssertNil(user.email)

        let calls = await transport.recorder.calls
        let signUp = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_up" })
        XCTAssertEqual(signUp.bodyJSON["phone"] as? String, "+905321234567")
        XCTAssertNil(signUp.bodyJSON["email"])
        XCTAssertNil(signUp.bodyJSON["labels"], "labels are not sent at sign-up")
        let verify = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_up/verify" })
        XCTAssertEqual(verify.bodyJSON["phone"] as? String, "+905321234567")
        XCTAssertEqual(verify.bodyJSON["code"] as? String, "123456")

        let other = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        let done = try await other.signUp(SignUpInput(username: "ece", password: "secret12", country: "DE"))
        guard case .completed(.signedIn(let u)) = done else { return XCTFail("expected an immediate sign-in") }
        XCTAssertEqual(u.username, "ece")
    }

    func testSignUpChecksIdentifiersBeforeSending() async throws {
        let transport = MockTransport(routes: [:])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        do {
            _ = try await fox.signUp(SignUpInput(password: "secret12", country: "DE"))
            XCTFail("expected missing_identifier")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, FoxLoginErrorCode.missingIdentifier)
        }
        do {
            _ = try await fox.signUp(SignUpInput(phone: "0532", country: "DE"))
            XCTFail("expected invalid_field")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_field")
        }
        let calls = await transport.recorder.calls
        XCTAssertTrue(calls.isEmpty)
    }

    func testGuestSignUpAndGuestDisabled() async throws {
        let on = MockTransport(routes: ["/v1/client/sign_up/guest": .response(status: 200, body: idSession(idUser(username: "guest-ab12c")))])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: on)
        let result = try await fox.signUpAsGuest(country: "DE")
        guard case .signedIn(let user) = result else { return XCTFail("expected signedIn") }
        XCTAssertEqual(user.username, "guest-ab12c")
        let guestCalls = await on.recorder.calls
        let call = try XCTUnwrap(guestCalls.first { $0.path == "/v1/client/sign_up/guest" })
        XCTAssertEqual(call.bodyJSON["country"] as? String, "DE")

        let off = MockTransport(routes: ["/v1/client/sign_up/guest": .response(status: 403, body: ["error": ["code": "guest_disabled", "message": "no"]])])
        do {
            _ = try await FoxLoginClient(publishableKey: "pk_live_eu_x", transport: off).signUpAsGuest(country: "DE")
            XCTFail("expected guest_disabled")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, FoxLoginErrorCode.guestDisabled)
        }
    }

    func testSignInCodeSendsTheIdentifier() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in/code": .response(status: 202, body: ["status": "code_sent"]),
            "/v1/client/sign_in/code/verify": .response(status: 200, body: idSession()),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        let status = try await fox.sendSignInCode(identifier: "+905321234567")
        XCTAssertEqual(status, "code_sent")
        let result = try await fox.verifySignInCode(identifier: "+905321234567", code: "111111")
        guard case .signedIn = result else { return XCTFail("expected signedIn") }
        let calls = await transport.recorder.calls
        let locate = try XCTUnwrap(calls.first { $0.path == "/v1/client/locate" })
        XCTAssertEqual(locate.bodyJSON["phone"] as? String, "+905321234567")
        let verify = try XCTUnwrap(calls.first { $0.path == "/v1/client/sign_in/code/verify" })
        XCTAssertEqual(verify.bodyJSON["identifier"] as? String, "+905321234567")
        XCTAssertEqual(verify.bodyJSON["code"] as? String, "111111")
    }

    func testPasswordResetByPhoneSendsIdentifier() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/password_reset": .response(status: 202, body: ["status": "code_sent"]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        _ = try await fox.startPasswordReset(.phone("+905321234567"))
        let resetCalls = await transport.recorder.calls
        let call = try XCTUnwrap(resetCalls.first { $0.path == "/v1/client/password_reset" })
        XCTAssertEqual(call.bodyJSON["identifier"] as? String, "+905321234567")
        XCTAssertNil(call.bodyJSON["email"])
    }

    func testIdentifierKindOfASignInBox() {
        XCTAssertEqual(FoxLoginClient.identifierKind(" a@b.com "), .email("a@b.com"))
        XCTAssertEqual(FoxLoginClient.identifierKind("+90 (532) 123-45-67"), .phone("+905321234567"))
        XCTAssertEqual(FoxLoginClient.identifierKind("ece_k"), .identifier("ece_k"))
        XCTAssertEqual(FoxLoginClient.identifierKind("05321234567"), .identifier("05321234567"))
    }

    func testIdentifierChangeFlow() async throws {
        let change: [String: Any] = [
            "id": "chg_1", "action": "change", "kind": "email",
            "steps": [["step": "factor", "done": false], ["step": "new_code", "done": false]],
            "factors": ["totp", "passkey"], "expires_at": "2026-12-13T01:00:00Z",
        ]
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: idSession(idUser(email: "a@b.com"))),
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/identifiers": .response(status: 200, body: [
                "identifiers": [["id": "idn_1", "kind": "email", "value": "a@b.com", "verified": true, "primary": true, "source": "user", "state": "active"]],
                "factors": ["totp": true, "passkey": false, "recovery_codes": true],
                "frozen": false,
            ]),
            "/v1/client/identifiers/changes": .response(status: 201, body: ["change": change]),
            "/v1/client/identifiers/changes/chg_1/factor": .response(status: 200, body: ["change": change]),
            "/v1/client/identifiers/changes/chg_1/confirm": .response(status: 200, body: [
                "user": idUser(email: "new@b.com"),
                "identifiers": [["id": "idn_2", "kind": "email", "value": "new@b.com", "verified": true, "primary": true]],
            ]),
            "/v1/client/identifiers/changes/chg_1": .response(status: 204, body: nil),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "secret12")

        let list = try await fox.listIdentifiers()
        XCTAssertEqual(list.identifiers.count, 1)
        XCTAssertEqual(list.factors?.hasStrongFactor, true)
        XCTAssertFalse(list.frozen)

        let started = try await fox.startIdentifierChange(action: .change, kind: "email", identifierId: "idn_1", value: "new@b.com")
        XCTAssertEqual(started.id, "chg_1")
        XCTAssertEqual(started.pendingSteps, ["factor", "new_code"])
        _ = try await fox.submitFactor(changeId: "chg_1", factor: .totp("222222"))
        let applied = try await fox.confirmIdentifierChange(changeId: "chg_1", code: "333333")
        XCTAssertEqual(applied.user?.email, "new@b.com")
        let stored = await fox.user
        XCTAssertEqual(stored?.email, "new@b.com")
        try await fox.cancelIdentifierChange(changeId: "chg_1")

        let calls = await transport.recorder.calls
        let create = try XCTUnwrap(calls.first { $0.path == "/v1/client/identifiers/changes" })
        XCTAssertEqual(create.method, "POST")
        XCTAssertEqual(create.headers["authorization"], "Bearer full-at")
        XCTAssertEqual(create.bodyJSON["action"] as? String, "change")
        XCTAssertEqual(create.bodyJSON["identifier_id"] as? String, "idn_1")
        XCTAssertEqual(create.bodyJSON["value"] as? String, "new@b.com")
        let factor = try XCTUnwrap(calls.first { $0.path == "/v1/client/identifiers/changes/chg_1/factor" })
        XCTAssertEqual(factor.bodyJSON["totp"] as? String, "222222")
        let cancel = try XCTUnwrap(calls.first { $0.path == "/v1/client/identifiers/changes/chg_1" })
        XCTAssertEqual(cancel.method, "DELETE")
    }

    func testStrongFactorRequiredExposesTheFactors() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: idSession()),
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/identifiers/changes": .response(status: 403, body: ["error": [
                "code": "strong_factor_required", "message": "Enable an authenticator app or a passkey first.",
                "details": ["factors": ["totp", "passkey"]],
            ] as [String: Any]]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "secret12")
        do {
            _ = try await fox.startIdentifierChange(action: .add, kind: "phone", value: "+905321234567")
            XCTFail("expected strong_factor_required")
        } catch let error as FoxLoginError {
            XCTAssertTrue(error.isStrongFactorRequired)
            XCTAssertEqual(error.requiredFactors, ["totp", "passkey"])
        }
    }

    func testUpdateProfileIdentifierChangeNeeds2fa() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: idSession()),
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/profile": .response(status: 409, body: ["error": [
                "code": "identifier_change_2fa_required", "message": "Change the phone with a strong factor.",
                "details": ["field": "phone", "factors": ["totp"], "steps": ["factor", "new_code"]],
            ] as [String: Any]]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "secret12")
        do {
            _ = try await fox.updateProfile(profile: ["phone": .string("+905321234567")])
            XCTFail("expected identifier_change_2fa_required")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.status, 409)
            XCTAssertEqual(error.code, FoxLoginErrorCode.identifierChange2faRequired)
            XCTAssertTrue(error.isIdentifierChange2faRequired)
            XCTAssertEqual(error.details["field"]?.stringValue, "phone")
            XCTAssertEqual(error.requiredFactors, ["totp"])
        }
    }

    func testErrorCodeConstants() {
        XCTAssertEqual(FoxLoginErrorCode.linkStale, "link_stale")
        XCTAssertEqual(FoxLoginErrorCode.identifierTaken, "identifier_taken")
        XCTAssertEqual(FoxLoginErrorCode.identifierChangeRequired, "identifier_change_required")
        XCTAssertEqual(FoxLoginErrorCode.identifierChange2faRequired, "identifier_change_2fa_required")
        XCTAssertEqual(FoxLoginErrorCode.lastIdentifier, "last_identifier")
        XCTAssertEqual(FoxLoginErrorCode.requiredIdentifier, "required_identifier")
        XCTAssertEqual(FoxLoginErrorCode.identifiersFrozen, "identifiers_frozen")
        XCTAssertEqual(FoxLoginErrorCode.labelsNotAllowed, "labels_not_allowed")
        XCTAssertEqual(FoxLoginErrorCode.planLimit, "plan_limit")
        XCTAssertEqual(FoxLoginErrorCode.customFieldNotDeletable, "custom_field_not_deletable")
        XCTAssertEqual(FoxLoginErrorCode.invalidPhone, "invalid_phone")
        XCTAssertEqual(FoxLoginErrorCode.invalidUsername, "invalid_username")
    }
}

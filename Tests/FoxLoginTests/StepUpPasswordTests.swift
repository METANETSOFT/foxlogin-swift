import Foundation
import XCTest
@testable import FoxLogin

// A password change on an account with a second factor: the step-up with a
// named factor or a passkey, then `changePassword`, offline.

private func session(n: Int) -> [String: Any] {
    [
        "user": [
            "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
            "name": NSNull(), "country": "DE", "status": "active", "labels": [String: String](),
            "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": NSNull(),
        ] as [String: Any],
        "session_id": "ses_1", "access_token": "at\(n)", "refresh_token": "rt\(n)",
        "token_type": "Bearer", "expires_in": 600,
    ]
}

private let config: [String: Any] = [
    "id": "app_1", "name": "Demo", "region": "EU",
    "sign_in": ["password": true],
    "passkeys": ["enabled": true, "rp_id": "demo.example"] as [String: Any],
    "regions": [
        "hosts": ["EU": "https://eu.auth.foxlogin.app"],
        "countries": [String: String](),
        "default": "EU",
    ] as [String: Any],
]

final class StepUpPasswordTests: XCTestCase {
    func testStepUpWithAFactorOrAPasskeyThenThePasswordChanges() async throws {
        let challenge: [String: Any] = [
            "passkey_token": "pkt_s", "options": ["publicKey": ["challenge": "abc"]], "expires_in": 300,
        ]
        let state = PasswordState()
        let transport = MockTransport(routes: [
            "/v1/client/app": .response(status: 200, body: config),
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": .response(status: 200, body: session(n: 1)),
            "/v1/client/step_up": .response(status: 200, body: [
                "session_id": "ses_1", "access_token": "at_code", "expires_in": 600,
                "auth_time": 1_765_400_000, "amr": ["pwd", "recovery", "mfa"], "mfa": true,
            ]),
            "/v1/client/step_up/passkey": .response(status: 200, body: challenge),
            "/v1/client/step_up/passkey/verify": .response(status: 200, body: [
                "session_id": "ses_1", "access_token": "at_passkey", "expires_in": 600,
                "auth_time": 1_765_400_100, "amr": ["pwd", "passkey", "mfa"], "mfa": true,
            ]),
            "/v1/client/password": .handler { call in
                if await state.next() == 1 {
                    return (403, ["error": [
                        "code": "reauthentication_required", "message": "x",
                        "details": ["second_factor": true, "factors": ["totp", "passkey"]] as [String: Any],
                    ] as [String: Any]], [:])
                }
                _ = call
                return (200, ["sessions_revoked": 2], [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        try await fox.signIn(email: "a@b.com", password: "pw")

        do {
            try await fox.changePassword(currentPassword: "pw", newPassword: "new-pw-123")
            XCTFail("expected reauthentication_required")
        } catch let e as FoxLoginError {
            XCTAssertEqual(e.code, "reauthentication_required")
            XCTAssertEqual(e.status, 403)
        }

        let r = try await fox.stepUp(code: "abcd-efgh", factor: "recovery_code")
        XCTAssertEqual(r.amr, ["pwd", "recovery", "mfa"])
        let fresh = try await fox.getToken()
        XCTAssertEqual(fresh, "at_code")

        let start = try await fox.startPasskeyStepUp()
        XCTAssertEqual(start.passkeyToken, "pkt_s")
        let credential: [String: JSONValue] = ["id": "cred", "type": "public-key"]
        let p = try await fox.stepUpWithPasskey(passkeyToken: "pkt_s", credential: credential)
        XCTAssertEqual(p, StepUpResult(authTime: 1_765_400_100, amr: ["pwd", "passkey", "mfa"], mfa: true))
        let afterPasskey = try await fox.getToken()
        XCTAssertEqual(afterPasskey, "at_passkey")

        let revoked = try await fox.changePassword(currentPassword: "pw", newPassword: "new-pw-123")
        XCTAssertEqual(revoked, 2)

        let calls = await transport.recorder.calls
        let stepUp = calls.first { $0.path == "/v1/client/step_up" }
        XCTAssertEqual(stepUp?.bodyJSON["code"] as? String, "abcd-efgh")
        XCTAssertEqual(stepUp?.bodyJSON["factor"] as? String, "recovery_code")
        XCTAssertEqual(stepUp?.headers["authorization"], "Bearer at1")
        let verify = calls.first { $0.path == "/v1/client/step_up/passkey/verify" }
        XCTAssertEqual(verify?.bodyJSON["passkey_token"] as? String, "pkt_s")
        XCTAssertNil(verify?.bodyJSON["mfa_token"])
        XCTAssertEqual(verify?.headers["authorization"], "Bearer at_code")
        let changes = calls.filter { $0.path == "/v1/client/password" }
        XCTAssertEqual(changes.count, 2)
        XCTAssertEqual(changes.last?.headers["authorization"], "Bearer at_passkey")
        XCTAssertEqual(changes.last?.bodyJSON["current_password"] as? String, "pw")
        XCTAssertEqual(changes.last?.bodyJSON["new_password"] as? String, "new-pw-123")
    }

    func testAStepUpWithoutAFactorSendsNone() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/app": .response(status: 200, body: config),
            "/v1/client/locate": .response(status: 200, body: ["region": "EU", "host": "https://eu.auth.foxlogin.app"]),
            "/v1/client/sign_in": .response(status: 200, body: session(n: 1)),
            "/v1/client/step_up": .response(status: 200, body: ["access_token": "at2", "expires_in": 600, "amr": ["pwd"], "mfa": false]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        try await fox.signIn(email: "a@b.com", password: "pw")
        _ = try await fox.stepUp(password: "pw", factor: "sms")
        let calls = await transport.recorder.calls
        let body = calls.first { $0.path == "/v1/client/step_up" }?.bodyJSON
        XCTAssertEqual(body?["password"] as? String, "pw")
        XCTAssertNil(body?["factor"])
        XCTAssertNil(body?["code"])
    }
}

private actor PasswordState {
    var n = 0
    func next() -> Int { n += 1; return n }
}

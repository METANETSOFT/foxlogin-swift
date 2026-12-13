import Foundation
import FoxLogin
import FoxLoginServer
import XCTest

/// The all-in-one product: `FoxLogin` brings the core and every feature.
final class AllInOneSplitTests: XCTestCase {
    func testFoxLoginClientIsTheFrontendCoreWithEveryFeature() async throws {
        XCTAssertTrue(FoxLoginClient.self == FoxLoginFrontend.self)
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: MockTransport(routes: [:]))
        // One method of each feature product, reachable through `import FoxLogin`.
        _ = try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth")              // FoxLoginSocial
        _ = try fox.hostedSignInURL(redirectURI: "myapp://auth", state: "s", codeChallenge: "c") // FoxLoginHosted
        _ = FoxLoginClient.createPkce()                                                          // FoxLoginHosted
        let passkeys: () async throws -> [Passkey] = { try await fox.listPasskeys() }            // FoxLoginPasskeys
        let totp: () async throws -> TotpSetup = { try await fox.setupTotp() }                    // FoxLoginMfa
        let sms: () async throws -> Void = { try await fox.sendSmsCode(phone: "+905321234567") }  // FoxLoginSms
        let invite: () async throws -> InvitationInfo = { try await fox.lookupInvitation(token: "fit_eu_1") } // FoxLoginInvitations
        let link: () async throws -> String = { try await fox.sendMagicLink(email: "a@b.com", redirectURI: "x") } // FoxLoginMagicLink
        _ = (passkeys, totp, sms, invite, link)
    }

    func testHandleRedirectReadsSocialReturnsAndSignInLinks() async throws {
        let session: [String: Any] = [
            "user": [
                "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
                "name": NSNull(), "country": "DE", "status": "active", "labels": [String: String](),
                "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": NSNull(),
            ] as [String: Any],
            "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
            "token_type": "Bearer", "expires_in": 600,
        ]
        let transport = MockTransport(routes: [
            "/v1/client/oauth/token": .response(status: 200, body: ["status": "mfa_required", "mfa_token": "mfa_2"]),
            "/v1/client/sign_in/magic_link/verify": .response(status: 200, body: session),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)

        let code = try await fox.handleRedirect(URL(string: "myapp://auth?fox_code=c1&state=s1")!, expectedState: "s1")
        XCTAssertEqual(code, .completed(.mfaRequired(mfaToken: "mfa_2")))
        let link = try await fox.handleRedirect(URL(string: "myapp://auth?fox_magic=mlt_1&fox_region=eu")!)
        guard case .completed(.signedIn(let user))? = link else { return XCTFail("expected completed") }
        XCTAssertEqual(user.id, "usr_eu_1")

        // The single-kind handlers stay available next to it.
        let ignored = try await fox.handleSocialRedirect(URL(string: "myapp://auth?fox_magic=mlt_2")!)
        XCTAssertNil(ignored)
    }

    func testTheServerProductVerifiesTokens() async throws {
        // `FoxLoginServer` is the server side: token verification (this SDK has no Management API client).
        let verifier = FoxTokenVerifier()
        await verifier.clearCache()
    }
}

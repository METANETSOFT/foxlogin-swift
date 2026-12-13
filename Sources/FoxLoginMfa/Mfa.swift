import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Two-factor authentication: TOTP and SMS second factor, their setup during a sign-in,
// and step-up. Product `FoxLoginMfa`; linked only when imported. The second sign-in step
// with a code (`verifyMfa`) is in the core.

/// The answer of `setupTotp(mfaToken:)`: the secret and an `otpauth://` URL
/// to show as a QR code.
public struct TotpSetup: Sendable, Equatable {
    public let secret: String
    public let otpauthURL: String

    public init(secret: String, otpauthURL: String) {
        self.secret = secret
        self.otpauthURL = otpauthURL
    }
}

/// The answer of `enableTotp(code:mfaToken:)`: the one-time recovery codes
/// (empty when the application turned them off) and, when a waiting
/// sign-in finished (`mfaToken`), the signed-in user.
public struct TotpEnabled: Sendable, Equatable {
    public let recoveryCodes: [String]
    public let user: FoxUser?

    public init(recoveryCodes: [String], user: FoxUser?) {
        self.recoveryCodes = recoveryCodes
        self.user = user
    }
}

struct TotpSetupResponse: Decodable {
    let secret: String
    let otpauthURL: String
    enum CodingKeys: String, CodingKey {
        case secret
        case otpauthURL = "otpauth_url"
    }
}

/// `totp/enable`: recovery codes, plus a session when an `mfa_token` finished a sign-in.
struct TotpEnableResponse: Decodable {
    let recoveryCodes: [String]?
    let user: FoxUser?
    let sessionId: String?
    let accessToken: String?
    let refreshToken: String?
    let tokenType: String?
    let expiresIn: Int?

    enum CodingKeys: String, CodingKey {
        case recoveryCodes = "recovery_codes"
        case user
        case sessionId = "session_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }
}

/// A 2FA call body: `code` (when any) and, during a sign-in, `mfa_token`.
struct MfaCallRequest: Encodable {
    let code: String?
    let mfaToken: String?
    enum CodingKeys: String, CodingKey {
        case code
        case mfaToken = "mfa_token"
    }
}

/// The answer of `stepUp(password:code:)`: when the user last proved who
/// they are and how. The stored access token now carries these claims.
public struct StepUpResult: Sendable, Equatable {
    /// Seconds since the epoch.
    public let authTime: Int64
    /// How the user signed in, e.g. `["pwd"]` or `["pwd", "otp"]`.
    public let amr: [String]
    /// Whether a second factor was used.
    public let mfa: Bool

    public init(authTime: Int64, amr: [String], mfa: Bool) {
        self.authTime = authTime
        self.amr = amr
        self.mfa = mfa
    }
}

/// The answer of `enableSmsMfa(code:mfaToken:)`: the number codes go to
/// and, when a waiting sign-in finished (`mfaToken`), the signed-in user.
public struct SmsMfaEnabled: Sendable, Equatable {
    public let phone: String
    public let user: FoxUser?

    public init(phone: String, user: FoxUser?) {
        self.phone = phone
        self.user = user
    }
}

struct StepUpResponse: Decodable {
    let sessionId: String?
    let accessToken: String?
    let expiresIn: Int?
    let authTime: Int64?
    let amr: [String]?
    let mfa: Bool?

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case accessToken = "access_token"
        case expiresIn = "expires_in"
        case authTime = "auth_time"
        case amr
        case mfa
    }
}

/// `mfa/sms/enable`: the number, plus a session when an `mfa_token` finished a sign-in.
struct SmsEnableResponse: Decodable {
    let phone: String?
    let user: FoxUser?
    let sessionId: String?
    let accessToken: String?
    let refreshToken: String?
    let tokenType: String?
    let expiresIn: Int?

    enum CodingKeys: String, CodingKey {
        case phone
        case user
        case sessionId = "session_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }
}

struct StepUpRequest: Encodable {
    let password: String?
    let code: String?
}

/// A 2FA call body with a `phone` (SMS setup) and, during a sign-in, `mfa_token`.
struct SmsSetupRequest: Encodable {
    let phone: String
    let mfaToken: String?
    enum CodingKeys: String, CodingKey {
        case phone
        case mfaToken = "mfa_token"
    }
}

extension FoxLoginFrontend {
    /// Starts two-factor setup: returns the secret and an `otpauth://` URL to
    /// show as a QR code. For the signed-in user, or with `mfaToken` from
    /// `.mfaSetupRequired` during a sign-in in an application that requires
    /// 2FA. Not active until `enableTotp(code:mfaToken:)`.
    public func setupTotp(mfaToken: String? = nil) async throws -> TotpSetup {
        let data = try await mfaCall("client.mfa.totp.setup", code: nil, mfaToken: mfaToken)
        let r = try decoder.decode(TotpSetupResponse.self, from: data)
        return TotpSetup(secret: r.secret, otpauthURL: r.otpauthURL)
    }

    /// Turns 2FA on with the first code from the authenticator app. Returns
    /// the one-time recovery codes (empty when the application turned them
    /// off) — show them once. With `mfaToken` the waiting sign-in finishes
    /// too: the session is stored and `user` is the signed-in user. When the
    /// account still owes something (`status: "requirements"`), `user` is
    /// `nil` and `requirementsToken` is set: see `completeRequirements()`.
    @discardableResult
    public func enableTotp(code: String, mfaToken: String? = nil) async throws -> TotpEnabled {
        let data = try await mfaCall("client.mfa.totp.enable", code: code, mfaToken: mfaToken)
        let r = try decoder.decode(TotpEnableResponse.self, from: data)
        var user: FoxUser?
        if let mfaToken, noteRequirements(data, host: mfaHosts[mfaToken] ?? entryHost) != nil {
            // The account still owes something: not a session (see `requirementsToken`).
            mfaHosts.removeValue(forKey: mfaToken)
        } else if let mfaToken, let signedIn = r.user, let accessToken = r.accessToken,
           let refreshToken = r.refreshToken, let expiresIn = r.expiresIn {
            let host = mfaHosts[mfaToken] ?? entryHost
            mfaHosts.removeValue(forKey: mfaToken)
            let tokens = TokenPair(
                sessionId: r.sessionId ?? "",
                accessToken: accessToken,
                refreshToken: refreshToken,
                tokenType: r.tokenType ?? "Bearer",
                expiresIn: expiresIn
            )
            try await save(user: signedIn, tokens: tokens, host: host)
            user = signedIn
        }
        return TotpEnabled(recoveryCodes: r.recoveryCodes ?? [], user: user)
    }

    /// Turns 2FA off for the signed-in user; needs a current code (or a
    /// recovery code). Throws `signed_out` (401) when nobody is signed in.
    public func disableTotp(code: String) async throws {
        _ = try await mfaCall("client.mfa.totp.disable", code: code, mfaToken: nil)
    }

    /// A 2FA call with the access token, or (during a sign-in) with the
    /// setup `mfaToken` in the body, sent to the host that issued it.
    private func mfaCall(_ op: String, code: String?, mfaToken: String?) async throws -> Data {
        if let mfaToken {
            return try await send(op, body: MfaCallRequest(code: code, mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost)
        }
        let token = try await requireToken()
        let body: Data
        do {
            body = try encoder.encode(MfaCallRequest(code: code, mfaToken: nil))
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
        return try await atAccountHost(op, bearer: token, body: body)
    }

    /// The signed-in user proves who they are again, with their `password`
    /// or a two-factor `code` (give exactly one, otherwise `invalid_field`,
    /// status 0). Your backend asks for this with `403 step_up_required`
    /// before a sensitive action. The stored access token is replaced by a
    /// fresh one; the refresh token stays.
    @discardableResult
    public func stepUp(password: String? = nil, code: String? = nil) async throws -> StepUpResult {
        let hasPassword = !(password ?? "").isEmpty
        let hasCode = !(code ?? "").isEmpty
        guard hasPassword != hasCode else {
            throw FoxLoginError(
                status: 0,
                code: "invalid_field",
                message: "Give the password or a code, not both.",
                details: ["field": .string(hasPassword ? "code" : "password")]
            )
        }
        let body = try encode(StepUpRequest(password: hasPassword ? password : nil, code: hasCode ? code : nil))
        let data = try await authed("client.step_up", body: body)
        let r = try decoder.decode(StepUpResponse.self, from: data)
        if let accessToken = r.accessToken, !accessToken.isEmpty {
            try await replaceAccessToken(accessToken, expiresIn: Int(r.expiresIn ?? 0), sessionId: r.sessionId)
        }
        return StepUpResult(authTime: r.authTime ?? 0, amr: r.amr ?? [], mfa: r.mfa ?? false)
    }

    /// During a sign-in that returned `.mfaRequired` with `sms` in its
    /// factors: texts the code. Finish with
    /// `verifyMfa(mfaToken:code:factor: "sms")`. Returns `code_sent`.
    @discardableResult
    public func sendMfaSmsCode(mfaToken: String) async throws -> String {
        try await status("client.sign_in.mfa.sms", body: MfaTokenRequest(mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost, fallback: "code_sent")
    }

    /// Starts SMS two-factor: texts a code to `phone`. For the signed-in
    /// user, or with `mfaToken` from `.mfaSetupRequired`. Not active until
    /// `enableSmsMfa(code:mfaToken:)`. A number that is not international
    /// throws `invalid_field` before anything is sent. Returns `code_sent`.
    @discardableResult
    public func setupSmsMfa(phone: String, mfaToken: String? = nil) async throws -> String {
        guard let normalized = normalizePhone(phone) else { throw Self.invalidPhoneError() }
        let data: Data
        if let mfaToken {
            data = try await send("client.mfa.sms.setup", body: SmsSetupRequest(phone: normalized, mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost)
        } else {
            let body = try encode(SmsSetupRequest(phone: normalized, mfaToken: nil))
            data = try await authed("client.mfa.sms.setup", body: body)
        }
        return Self.statusOf(data, fallback: "code_sent")
    }

    /// Turns SMS two-factor on with the texted code. With `mfaToken` the
    /// waiting sign-in finishes too: the session is stored and `user` is the
    /// signed-in user.
    @discardableResult
    public func enableSmsMfa(code: String, mfaToken: String? = nil) async throws -> SmsMfaEnabled {
        let data = try await mfaCall("client.mfa.sms.enable", code: code, mfaToken: mfaToken)
        let r = try decoder.decode(SmsEnableResponse.self, from: data)
        var user: FoxUser?
        if let mfaToken, noteRequirements(data, host: mfaHosts[mfaToken] ?? entryHost) != nil {
            // The account still owes something: not a session (see `requirementsToken`).
            mfaHosts.removeValue(forKey: mfaToken)
        } else if let mfaToken, let signedIn = r.user, let accessToken = r.accessToken,
           let refreshToken = r.refreshToken, let expiresIn = r.expiresIn {
            let host = mfaHosts[mfaToken] ?? entryHost
            mfaHosts.removeValue(forKey: mfaToken)
            let tokens = TokenPair(
                sessionId: r.sessionId ?? "",
                accessToken: accessToken,
                refreshToken: refreshToken,
                tokenType: r.tokenType ?? "Bearer",
                expiresIn: expiresIn
            )
            try await save(user: signedIn, tokens: tokens, host: host)
            user = signedIn
        }
        return SmsMfaEnabled(phone: r.phone ?? "", user: user)
    }

    /// Texts a fresh code to the signed-in user's two-factor number (before
    /// `stepUp` or `removeSmsMfa`). Returns `code_sent`.
    @discardableResult
    public func sendSmsMfaCode() async throws -> String {
        let data = try await mfaCall("client.mfa.sms.send", code: nil, mfaToken: nil)
        return Self.statusOf(data, fallback: "code_sent")
    }

    /// Turns SMS two-factor off for the signed-in user; needs a current code.
    public func removeSmsMfa(code: String) async throws {
        _ = try await mfaCall("client.mfa.sms.remove", code: code, mfaToken: nil)
    }
}

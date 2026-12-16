import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// What a step-up gives back (`stepUp` in `FoxLoginMfa`, `stepUpWithPasskey` in
// `FoxLoginPasskeys`), and the signed-in user's own password change.

/// The answer of a step-up (`stepUp(password:code:factor:)`,
/// `stepUpWithPasskey(credential:)`): when the user last proved who they are
/// and how. The stored access token now carries these claims.
public struct StepUpResult: Sendable, Equatable {
    /// Seconds since the epoch.
    public let authTime: Int64
    /// How the user proved it, e.g. `["pwd"]`, `["pwd", "totp", "mfa"]` or
    /// `["pwd", "passkey", "mfa"]`.
    public let amr: [String]
    /// Whether a second factor was used.
    public let mfa: Bool

    public init(authTime: Int64, amr: [String], mfa: Bool) {
        self.authTime = authTime
        self.amr = amr
        self.mfa = mfa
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

struct ChangePasswordRequest: Encodable {
    let currentPassword: String?
    let newPassword: String

    enum CodingKeys: String, CodingKey {
        case currentPassword = "current_password"
        case newPassword = "new_password"
    }
}

struct ChangePasswordResponse: Decodable {
    let sessionsRevoked: Int?

    enum CodingKeys: String, CodingKey {
        case sessionsRevoked = "sessions_revoked"
    }
}

extension FoxLoginFrontend {
    /// Keeps the fresh access token of a step-up answer as the session's and
    /// returns its facts.
    package func applyStepUp(_ data: Data) async throws -> StepUpResult {
        let r = try decoder.decode(StepUpResponse.self, from: data)
        if let accessToken = r.accessToken, !accessToken.isEmpty {
            try await replaceAccessToken(accessToken, expiresIn: Int(r.expiresIn ?? 0), sessionId: r.sessionId)
        }
        return StepUpResult(authTime: r.authTime ?? 0, amr: r.amr ?? [], mfa: r.mfa ?? false)
    }

    /// The signed-in user changes their password (`POST /v1/client/password`).
    /// An account that has a password sends it as `currentPassword`; an
    /// account without one (it signs in with a code, a link, a passkey or a
    /// provider) leaves it `nil` and sets its first password. An account with
    /// a second factor must also have passed one of them in the last 10
    /// minutes (a step-up, or a sign-in with the second step), otherwise
    /// `403 reauthentication_required` with `details["factors"]`: call
    /// `stepUp` or `stepUpWithPasskey`, then repeat. Every other session of
    /// the user ends; returns how many.
    ///
    /// ```swift
    /// do {
    ///     try await fox.changePassword(currentPassword: old, newPassword: new)
    /// } catch let e as FoxLoginError where e.code == "reauthentication_required" {
    ///     try await fox.stepUp(code: codeFromAuthenticator)
    ///     try await fox.changePassword(currentPassword: old, newPassword: new)
    /// }
    /// ```
    ///
    /// Errors: `invalid_credentials` (401, wrong current password),
    /// `current_password_required`, `weak_password`, `password_leaked` (400),
    /// `reauthentication_required` (403), `signed_out` (401).
    @discardableResult
    public func changePassword(currentPassword: String? = nil, newPassword: String) async throws -> Int {
        let current = (currentPassword ?? "").isEmpty ? nil : currentPassword
        let body = try encode(ChangePasswordRequest(currentPassword: current, newPassword: newPassword))
        let data = try await authed("client.password.change", body: body)
        return (try? decoder.decode(ChangePasswordResponse.self, from: data).sessionsRevoked) ?? 0
    }
}

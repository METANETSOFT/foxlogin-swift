import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Passkeys (WebAuthn): adding, listing, renaming and deleting them, signing in and the
// second step with one. Product `FoxLoginPasskeys`; linked only when imported.
//
// Hand `PasskeyChallenge.options` to AuthenticationServices
// (`ASAuthorizationPlatformPublicKeyCredentialProvider`) and pass its
// answer, in WebAuthn's JSON form, as `credential`.

/// A passkey of the signed-in user.
public struct Passkey: Codable, Sendable, Equatable {
    public let id: String
    public let name: String
    /// The passkey's provider syncs it to the user's other devices.
    public let backedUp: Bool
    public let createdAt: String?
    public let lastUsedAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case backedUp = "backed_up"
        case createdAt = "created_at"
        case lastUsedAt = "last_used_at"
    }

    public init(id: String, name: String, backedUp: Bool, createdAt: String?, lastUsedAt: String?) {
        self.id = id
        self.name = name
        self.backedUp = backedUp
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        backedUp = try c.decodeIfPresent(Bool.self, forKey: .backedUp) ?? false
        createdAt = try c.decodeIfPresent(String.self, forKey: .createdAt)
        lastUsedAt = try c.decodeIfPresent(String.self, forKey: .lastUsedAt)
    }
}

/// The start of a passkey ceremony. Hand `options` (`{"publicKey": {...}}`,
/// WebAuthn's JSON form) to `ASAuthorizationPlatformPublicKeyCredentialProvider`
/// (or another passkey API), then send its answer back with `passkeyToken`.
public struct PasskeyChallenge: Decodable, Sendable, Equatable {
    /// Send it back with the authenticator's answer. Works once, for 5 minutes.
    public let passkeyToken: String
    public let options: [String: JSONValue]
    public let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case passkeyToken = "passkey_token"
        case options
        case expiresIn = "expires_in"
    }

    public init(passkeyToken: String, options: [String: JSONValue], expiresIn: Int) {
        self.passkeyToken = passkeyToken
        self.options = options
        self.expiresIn = expiresIn
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        passkeyToken = try c.decode(String.self, forKey: .passkeyToken)
        options = try c.decodeIfPresent([String: JSONValue].self, forKey: .options) ?? [:]
        expiresIn = try c.decodeIfPresent(Int.self, forKey: .expiresIn) ?? 0
    }
}

struct PasskeyList: Decodable {
    let data: [Passkey]
}

struct RenamePasskeyRequest: Encodable {
    let name: String
}

struct FinishPasskeyRegistrationRequest: Encodable {
    let passkeyToken: String
    let credential: [String: JSONValue]
    let name: String?
    enum CodingKeys: String, CodingKey {
        case passkeyToken = "passkey_token"
        case credential
        case name
    }
}

struct FinishPasskeyRequest: Encodable {
    let mfaToken: String?
    let passkeyToken: String
    let credential: [String: JSONValue]
    enum CodingKeys: String, CodingKey {
        case mfaToken = "mfa_token"
        case passkeyToken = "passkey_token"
        case credential
    }
}

extension FoxLoginFrontend {
    /// Starts adding a passkey for the signed-in user.
    public func startPasskeyRegistration() async throws -> PasskeyChallenge {
        let data = try await authed("client.passkeys.register.start")
        return try decoder.decode(PasskeyChallenge.self, from: data)
    }

    /// Saves the passkey the authenticator created. `name` defaults on the
    /// server.
    @discardableResult
    public func finishPasskeyRegistration(passkeyToken: String, credential: [String: JSONValue], name: String? = nil) async throws -> Passkey {
        let body = try encode(FinishPasskeyRegistrationRequest(passkeyToken: passkeyToken, credential: credential, name: (name?.isEmpty ?? true) ? nil : name))
        let data = try await authed("client.passkeys.register.finish", body: body)
        return try decoder.decode(Passkey.self, from: data)
    }

    /// The signed-in user's passkeys.
    public func listPasskeys() async throws -> [Passkey] {
        let data = try await authed("client.passkeys.list")
        return try decoder.decode(PasskeyList.self, from: data).data
    }

    /// Renames one of the signed-in user's passkeys.
    @discardableResult
    public func renamePasskey(id: String, name: String) async throws -> Passkey {
        let body = try encode(RenamePasskeyRequest(name: name))
        let data = try await authed("client.passkeys.update", params: ["passkey_id": id], body: body)
        return try decoder.decode(Passkey.self, from: data)
    }

    /// Deletes one of the signed-in user's passkeys.
    public func deletePasskey(id: String) async throws {
        _ = try await authed("client.passkeys.delete", params: ["passkey_id": id])
    }

    /// Sign-in with a passkey, step 1: the challenge for the passkey prompt
    /// (no email needed).
    public func startPasskeySignIn() async throws -> PasskeyChallenge {
        let data = try await call("client.sign_in.passkey")
        return try decoder.decode(PasskeyChallenge.self, from: data)
    }

    /// Step 2: the authenticator's answer signs the user in. Resolves like
    /// `signIn`.
    @discardableResult
    public func finishPasskeySignIn(passkeyToken: String, credential: [String: JSONValue]) async throws -> SignInResult {
        try await completeSignIn("client.sign_in.passkey.verify", body: FinishPasskeyRequest(mfaToken: nil, passkeyToken: passkeyToken, credential: credential))
    }

    /// During a sign-in that returned `.mfaRequired` with `passkey` in its
    /// factors: the challenge for the passkey prompt.
    public func startPasskeyMfa(mfaToken: String) async throws -> PasskeyChallenge {
        let data = try await send("client.sign_in.mfa.passkey", body: MfaTokenRequest(mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost)
        return try decoder.decode(PasskeyChallenge.self, from: data)
    }

    /// Finishes the sign-in with the passkey's answer; stores the session
    /// and returns the signed-in user. A sign-in that still owes something
    /// throws `requirements_pending` (see `verifyMfa`).
    @discardableResult
    public func finishPasskeyMfa(mfaToken: String, passkeyToken: String, credential: [String: JSONValue]) async throws -> FoxUser {
        let host = mfaHosts[mfaToken] ?? entryHost
        let body = FinishPasskeyRequest(mfaToken: mfaToken, passkeyToken: passkeyToken, credential: credential)
        let data = try await send("client.sign_in.mfa.passkey.verify", body: body, host: host)
        mfaHosts.removeValue(forKey: mfaToken)
        try await rejectRequirements(data, host: host)
        let payload = try decoder.decode(SessionPayload.self, from: data)
        try await save(user: payload.user, tokens: payload.tokenPair, host: host)
        return payload.user
    }

    /// Step-up with a passkey, step 1: the challenge for the passkey prompt,
    /// with the signed-in user's passkeys (`POST /v1/client/step_up/passkey`).
    /// Throws `no_passkey` (400) when the user has none.
    public func startPasskeyStepUp() async throws -> PasskeyChallenge {
        let data = try await authed("client.step_up.passkey")
        return try decoder.decode(PasskeyChallenge.self, from: data)
    }

    /// Step 2: the authenticator's answer proves the user again, like
    /// `stepUp(code:)`: the stored access token is replaced by a fresh one
    /// with `mfa` set. A passkey that does not verify throws
    /// `invalid_passkey` (401); an expired challenge `invalid_passkey_token`.
    @discardableResult
    public func stepUpWithPasskey(passkeyToken: String, credential: [String: JSONValue]) async throws -> StepUpResult {
        let body = try encode(FinishPasskeyRequest(mfaToken: nil, passkeyToken: passkeyToken, credential: credential))
        return try await applyStepUp(try await authed("client.step_up.passkey.verify", body: body))
    }
}

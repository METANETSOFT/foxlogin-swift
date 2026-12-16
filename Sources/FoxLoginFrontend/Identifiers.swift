import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Identifier management (the signed-in user adds, changes or deletes an email, a phone number
// or a username; `/v1/client/identifiers…`). Works with a full session, and with the
// requirements token of a sign-in that still owes a verified identifier.

/// Which second factors the user has enrolled, from `listIdentifiers()`.
public struct IdentifierFactors: Codable, Sendable, Equatable {
    public let totp: Bool
    public let passkey: Bool
    public let recoveryCodes: Bool

    enum CodingKeys: String, CodingKey {
        case totp
        case passkey
        case recoveryCodes = "recovery_codes"
    }

    public init(totp: Bool, passkey: Bool, recoveryCodes: Bool) {
        self.totp = totp
        self.passkey = passkey
        self.recoveryCodes = recoveryCodes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        totp = Self.flag(c, .totp)
        passkey = Self.flag(c, .passkey)
        recoveryCodes = Self.flag(c, .recoveryCodes)
    }

    /// A `true`/`false`, or a count (`> 0`).
    private static func flag(_ c: KeyedDecodingContainer<CodingKeys>, _ key: CodingKeys) -> Bool {
        if let b = try? c.decodeIfPresent(Bool.self, forKey: key) { return b }
        if let n = try? c.decodeIfPresent(Int.self, forKey: key) { return n > 0 }
        return false
    }

    /// Whether any factor that satisfies the strong-factor rule (TOTP,
    /// passkey, recovery codes) is enrolled.
    public var hasStrongFactor: Bool { totp || passkey || recoveryCodes }
}

/// `GET /v1/client/identifiers`: every identifier of the user, the strong
/// factors they have, and whether changes are frozen.
public struct IdentifierList: Decodable, Sendable, Equatable {
    public let identifiers: [FoxIdentifier]
    public let factors: IdentifierFactors?
    public let frozen: Bool

    enum CodingKeys: String, CodingKey {
        case identifiers
        case factors
        case frozen
    }

    public init(identifiers: [FoxIdentifier], factors: IdentifierFactors?, frozen: Bool) {
        self.identifiers = identifiers
        self.factors = factors
        self.frozen = frozen
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        identifiers = try c.decodeIfPresent([FoxIdentifier].self, forKey: .identifiers) ?? []
        factors = try? c.decodeIfPresent(IdentifierFactors.self, forKey: .factors)
        frozen = (try? c.decodeIfPresent(Bool.self, forKey: .frozen)) ?? false
    }
}

/// An identifier change in progress (`POST /v1/client/identifiers/changes`).
public struct IdentifierChange: Decodable, Sendable, Equatable {
    /// One step of the change: `factor` (TOTP, passkey or recovery code) or
    /// `new_code` (a code to the new value), and whether it is done.
    /// `old_code` (a code to the value being changed) appears only on legacy
    /// changes started before 2026-12-15.
    public struct Step: Decodable, Sendable, Equatable {
        public let step: String
        public let done: Bool

        public init(step: String, done: Bool) {
            self.step = step
            self.done = done
        }
    }

    public let id: String
    /// `add`, `change` or `delete`.
    public let action: String
    /// `email`, `phone` or `username`.
    public let kind: String
    public let steps: [Step]
    /// The strong factors the `factor` step accepts.
    public let factors: [String]
    public let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case action
        case kind
        case steps
        case factors
        case expiresAt = "expires_at"
    }

    public init(id: String, action: String, kind: String, steps: [Step], factors: [String] = [], expiresAt: String? = nil) {
        self.id = id
        self.action = action
        self.kind = kind
        self.steps = steps
        self.factors = factors
        self.expiresAt = expiresAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? ""
        steps = try c.decodeIfPresent([Step].self, forKey: .steps) ?? []
        factors = (try? c.decodeIfPresent([String].self, forKey: .factors)) ?? []
        expiresAt = try c.decodeIfPresent(String.self, forKey: .expiresAt)
    }

    /// The steps not done yet, in order.
    public var pendingSteps: [String] { steps.filter { !$0.done }.map(\.step) }
}

/// The answer of a step of an identifier change (or of a primary switch /
/// dispute restore): whichever of `change`, `user` and `identifiers` the
/// server sent.
public struct IdentifierUpdate: Decodable, Sendable, Equatable {
    public let change: IdentifierChange?
    public let user: FoxUser?
    public let identifiers: [FoxIdentifier]?
    public let status: String?

    enum CodingKeys: String, CodingKey {
        case change
        case user
        case identifiers
        case status
    }

    public init(change: IdentifierChange? = nil, user: FoxUser? = nil, identifiers: [FoxIdentifier]? = nil, status: String? = nil) {
        self.change = change
        self.user = user
        self.identifiers = identifiers
        self.status = status
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        change = try? c.decodeIfPresent(IdentifierChange.self, forKey: .change)
        user = try? c.decodeIfPresent(FoxUser.self, forKey: .user)
        identifiers = try? c.decodeIfPresent([FoxIdentifier].self, forKey: .identifiers)
        status = try? c.decodeIfPresent(String.self, forKey: .status)
    }
}

/// The passkey challenge of an identifier change's `factor` step.
public struct IdentifierChangePasskeyOptions: Decodable, Sendable, Equatable {
    public let passkeyToken: String
    /// The WebAuthn options (`{"publicKey": …}`) for the passkey prompt.
    public let options: JSONValue

    enum CodingKeys: String, CodingKey {
        case passkeyToken = "passkey_token"
        case options
    }

    public init(passkeyToken: String, options: JSONValue) {
        self.passkeyToken = passkeyToken
        self.options = options
    }
}

/// A strong factor for an identifier change or a dispute restore. SMS and
/// email codes never count.
public enum IdentifierFactor: Sendable, Equatable {
    case totp(String)
    case recoveryCode(String)
    /// The token of `passkeyOptionsForChange` and the WebAuthn assertion JSON.
    case passkey(token: String, credential: [String: JSONValue])

    var body: JSONValue {
        switch self {
        case .totp(let code): return ["totp": .string(code)]
        case .recoveryCode(let code): return ["recovery_code": .string(code)]
        case .passkey(let token, let credential):
            return ["passkey_token": .string(token), "credential": .object(credential)]
        }
    }
}

/// `add`, `change` or `delete`.
public enum IdentifierAction: String, Sendable, Equatable {
    case add
    case change
    case delete
}

extension FoxLoginFrontend {
    private func identifierCall(_ op: String, params: [String: String] = [:], body: JSONValue? = nil) async throws -> Data {
        let encoded = try body.map { try encode($0) }
        return try await sessionOrRequirements(op, params: params, body: encoded)
    }

    private func readUpdate(_ data: Data) async throws -> IdentifierUpdate {
        if data.isEmpty { return IdentifierUpdate() }
        let update: IdentifierUpdate
        do {
            update = try decoder.decode(IdentifierUpdate.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the answer: \(error)")
        }
        if let user = update.user { try await storeUser(user) }
        return update
    }

    /// Every identifier of the signed-in user, their strong factors and
    /// whether changes are frozen (`GET /v1/client/identifiers`).
    public func listIdentifiers() async throws -> IdentifierList {
        let data = try await identifierCall("client.identifiers.list")
        do {
            return try decoder.decode(IdentifierList.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the identifiers: \(error)")
        }
    }

    /// Starts adding, changing or deleting an identifier. `identifierId`
    /// names the value to change or delete; `value` is the new value (add,
    /// change). Walk `change.steps` with `submitFactor` and
    /// `confirmIdentifierChange`: `factor` then `new_code` for an email or
    /// phone add / change, `factor` only for a delete or a username. No code
    /// goes to the old value.
    ///
    /// Errors: `strong_factor_required` (403, set up an authenticator app or
    /// a passkey first), `identifiers_frozen` (423), `last_identifier` /
    /// `required_identifier` / `identifier_taken` (409), `plan_limit` (402).
    public func startIdentifierChange(
        action: IdentifierAction,
        kind: String,
        identifierId: String? = nil,
        value: String? = nil
    ) async throws -> IdentifierChange {
        var o: [String: JSONValue] = ["action": .string(action.rawValue), "kind": .string(kind)]
        if let identifierId { o["identifier_id"] = .string(identifierId) }
        if let value { o["value"] = .string(value) }
        let data = try await identifierCall("client.identifiers.changes.create", body: .object(o))
        let update = try await readUpdate(data)
        guard let change = update.change else {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "The answer has no change.")
        }
        return change
    }

    /// The legacy `old_code` step: the code sent to the value being changed.
    @available(*, deprecated, message: "No code goes to the old value any more; only changes started before 2026-12-15 carry an old_code step.")
    @discardableResult
    public func submitOldCode(changeId: String, code: String) async throws -> IdentifierUpdate {
        let data = try await identifierCall("client.identifiers.changes.old_code", params: ["change_id": changeId], body: ["code": .string(code)])
        return try await readUpdate(data)
    }

    /// The passkey challenge for the `factor` step.
    public func passkeyOptionsForChange(changeId: String) async throws -> IdentifierChangePasskeyOptions {
        let data = try await identifierCall("client.identifiers.changes.passkey_options", params: ["change_id": changeId], body: [:])
        return try decoder.decode(IdentifierChangePasskeyOptions.self, from: data)
    }

    /// The `factor` step: TOTP, a recovery code or a passkey. When the
    /// factor is done, the server sends the code to the new value (email,
    /// phone).
    @discardableResult
    public func submitFactor(changeId: String, factor: IdentifierFactor) async throws -> IdentifierUpdate {
        let data = try await identifierCall("client.identifiers.changes.factor", params: ["change_id": changeId], body: factor.body)
        return try await readUpdate(data)
    }

    /// Applies the change; `code` is the code sent to the new value (none
    /// for a username or a delete). Returns the updated user and
    /// identifiers; the stored user is replaced.
    @discardableResult
    public func confirmIdentifierChange(changeId: String, code: String? = nil) async throws -> IdentifierUpdate {
        var o: [String: JSONValue] = [:]
        if let code { o["code"] = .string(code) }
        let data = try await identifierCall("client.identifiers.changes.confirm", params: ["change_id": changeId], body: .object(o))
        return try await readUpdate(data)
    }

    /// Sends the pending code of the change again.
    @discardableResult
    public func resendIdentifierChangeCode(changeId: String) async throws -> IdentifierUpdate {
        let data = try await identifierCall("client.identifiers.changes.resend", params: ["change_id": changeId], body: [:])
        return try await readUpdate(data)
    }

    /// Drops a change in progress.
    public func cancelIdentifierChange(changeId: String) async throws {
        _ = try await identifierCall("client.identifiers.changes.cancel", params: ["change_id": changeId])
    }

    /// Makes a verified extra value the primary one of its kind.
    @discardableResult
    public func makeIdentifierPrimary(identifierId: String) async throws -> IdentifierUpdate {
        let data = try await identifierCall("client.identifiers.primary", params: ["identifier_id": identifierId], body: [:])
        return try await readUpdate(data)
    }

    /// "This wasn't me": the token from the notice sent to the old value
    /// freezes the account's identifier changes. No sign-in needed.
    @discardableResult
    public func disputeIdentifierChange(token: String) async throws -> IdentifierUpdate {
        let host = await resolvedEntryHost()
        let data = try await send("client.identifiers.dispute", body: TokenRequest(token: token), host: host)
        return try await readUpdate(data)
    }

    /// Restores the old value of a disputed change and unfreezes the
    /// account, with a strong factor enrolled before the change.
    @discardableResult
    public func restoreIdentifierDispute(disputeId: String, factor: IdentifierFactor) async throws -> IdentifierUpdate {
        let data = try await identifierCall("client.identifiers.disputes.restore", params: ["dispute_id": disputeId], body: factor.body)
        return try await readUpdate(data)
    }
}

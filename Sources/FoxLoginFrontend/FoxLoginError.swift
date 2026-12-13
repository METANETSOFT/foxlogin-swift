import Foundation

/// Every failed Fox Login call throws this.
///
/// `code` is stable and meant for programs; `message` is for people.
public struct FoxLoginError: Error, Sendable, Equatable, CustomStringConvertible {
    /// HTTP status code, or `0` for a transport-level failure (no response).
    public let status: Int

    /// A stable machine-readable error code, e.g. `invalid_publishable_key`.
    public let code: String

    /// A human-readable description of what went wrong.
    public let message: String

    /// Whether retrying the same call might succeed.
    public let retryable: Bool

    /// Seconds to wait before retrying, from the `Retry-After` header.
    public let retryAfter: Int?

    /// The region the error came from, when known.
    public let region: String?

    /// Extra machine-readable context, e.g. `{"user_id": "usr_..."}`.
    public let details: [String: JSONValue]

    public init(
        status: Int,
        code: String,
        message: String,
        retryable: Bool = false,
        retryAfter: Int? = nil,
        region: String? = nil,
        details: [String: JSONValue] = [:]
    ) {
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.retryAfter = retryAfter
        self.region = region
        self.details = details
    }

    public var description: String {
        "FoxLoginError(status: \(status), code: \(code), message: \(message))"
    }
}

extension FoxLoginError: LocalizedError {
    public var errorDescription: String? { message }
}

/// Stable `FoxLoginError.code` values of flexible sign-in identifiers and
/// requirements, for `switch error.code`.
public enum FoxLoginErrorCode {
    /// 403: adding, changing or deleting an identifier needs an
    /// authenticator app, a passkey or recovery codes first
    /// (`details["factors"]`).
    public static let strongFactorRequired = "strong_factor_required"
    /// 410: a link (magic link, reset, verification, invitation, dispute)
    /// points at a value the account no longer has.
    public static let linkStale = "link_stale"
    /// 403: the token belongs to a sign-in that still has requirements
    /// (`details["requirements"]`); see `completeRequirements()`.
    public static let requirementsPending = "requirements_pending"
    /// 409: another account holds the value.
    public static let identifierTaken = "identifier_taken"
    /// 409: `phone` / `username` / `email` can't be changed through the
    /// profile; use the identifier change flow.
    public static let identifierChangeRequired = "identifier_change_required"
    /// 409: the account's last identifier can't be deleted.
    public static let lastIdentifier = "last_identifier"
    /// 409: the last value of a required kind can't be deleted.
    public static let requiredIdentifier = "required_identifier"
    /// 423: identifier changes are frozen (a disputed change).
    public static let identifiersFrozen = "identifiers_frozen"
    /// 400: end users can't pick labels at sign-up.
    public static let labelsNotAllowed = "labels_not_allowed"
    /// 403: the application does not allow guest accounts.
    public static let guestDisabled = "guest_disabled"
    /// 400: no email, phone or username was given.
    public static let missingIdentifier = "missing_identifier"
    /// 402: the plan does not include this (several values of a kind, guests).
    public static let planLimit = "plan_limit"
    /// 422: a custom field can be deleted only after 30 days off.
    public static let customFieldNotDeletable = "custom_field_not_deletable"
    /// 400: not an international phone number.
    public static let invalidPhone = "invalid_phone"
    /// 400: not a valid username.
    public static let invalidUsername = "invalid_username"
    /// 401: `applicationId` (or `multiApp`) was not given to `FoxTokenVerifier.verify`. Every
    /// application in a region signs with the same region key, so a valid signature alone
    /// never says which application issued a token (fox-operations#3960).
    public static let missingApplicationId = "missing_application_id"
}

extension FoxLoginError {
    /// Whether the error is `requirements_pending` (a restricted sign-in).
    public var isRequirementsPending: Bool { code == FoxLoginErrorCode.requirementsPending }
    /// Whether the error is `strong_factor_required`.
    public var isStrongFactorRequired: Bool { code == FoxLoginErrorCode.strongFactorRequired }
    /// The strong factors the server lists (`details["factors"]`) for
    /// `strong_factor_required`.
    public var requiredFactors: [String] {
        guard case .array(let items)? = details["factors"] else { return [] }
        return items.compactMap { $0.stringValue }
    }
}

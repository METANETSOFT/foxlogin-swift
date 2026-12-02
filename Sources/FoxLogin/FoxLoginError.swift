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

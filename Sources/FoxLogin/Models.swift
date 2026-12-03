import Foundation

/// A Fox Login end user.
public struct FoxUser: Codable, Sendable, Equatable {
    public let id: String
    public let region: String
    public let email: String
    public let emailVerified: Bool
    public let name: String?
    public let country: String
    public let status: String
    public let labels: [String: String]
    public let createdAt: String
    public let lastSignInAt: String?
    /// Values of the application's user fields (username, phone, custom
    /// fields…), or `nil` when the user has none.
    public let profile: [String: JSONValue]?

    enum CodingKeys: String, CodingKey {
        case id
        case region
        case email
        case emailVerified = "email_verified"
        case name
        case country
        case status
        case labels
        case createdAt = "created_at"
        case lastSignInAt = "last_sign_in_at"
        case profile
    }

    public init(
        id: String,
        region: String,
        email: String,
        emailVerified: Bool,
        name: String?,
        country: String,
        status: String,
        labels: [String: String],
        createdAt: String,
        lastSignInAt: String?,
        profile: [String: JSONValue]? = nil
    ) {
        self.id = id
        self.region = region
        self.email = email
        self.emailVerified = emailVerified
        self.name = name
        self.country = country
        self.status = status
        self.labels = labels
        self.createdAt = createdAt
        self.lastSignInAt = lastSignInAt
        self.profile = profile
    }
}

/// An access/refresh token pair.
public struct TokenPair: Codable, Sendable, Equatable {
    public let sessionId: String
    public let accessToken: String
    public let refreshToken: String
    public let tokenType: String
    public let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }

    public init(sessionId: String, accessToken: String, refreshToken: String, tokenType: String, expiresIn: Int) {
        self.sessionId = sessionId
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.tokenType = tokenType
        self.expiresIn = expiresIn
    }
}

/// The signed-in/signed-out state of a `FoxLoginClient`, delivered through `changes()`.
public enum AuthState: Sendable, Equatable {
    case signedIn(FoxUser)
    case signedOut
}

/// The result of a sign-in step (`signIn`, `verifySignUp`, `signInWithCode`,
/// `confirmPasswordReset`): either the user is signed in, or the account has
/// two-factor authentication on and a second factor is needed. Nothing is
/// stored for `.mfaRequired`; finish with `verifyMfa(mfaToken:code:)`.
public enum SignInResult: Sendable, Equatable {
    /// The user is signed in; the session has been stored.
    case signedIn(FoxUser)
    /// The account has two-factor authentication on. Call
    /// `verifyMfa(mfaToken:code:)` with this token and the user's code.
    case mfaRequired(mfaToken: String)
}

/// Whether a user field is shown at sign-up (`mode`: `off`, `optional` or
/// `required`) and whether the user may change it later.
public struct FieldRule: Codable, Sendable, Equatable {
    public let mode: String
    public let editable: Bool
}

/// An application-defined user field. `type` is `text`, `number`, `date`,
/// `boolean`, `select` or `url`; `options` is set for `select`.
public struct CustomField: Codable, Sendable, Equatable {
    public let key: String
    public let label: String
    public let type: String
    public let mode: String
    public let editable: Bool
    public let options: [String]?
}

/// The public configuration of an application, from `getAppConfig()`:
/// which sign-in methods are on, the providers and the user fields the
/// sign-up form should show.
public struct AppConfig: Codable, Sendable, Equatable {
    public struct SignInMethods: Codable, Sendable, Equatable {
        public let password: Bool
        public let emailCode: Bool

        enum CodingKeys: String, CodingKey {
            case password
            case emailCode = "email_code"
        }
    }

    public struct ProviderState: Codable, Sendable, Equatable {
        public let enabled: Bool
    }

    public struct Providers: Codable, Sendable, Equatable {
        public let google: ProviderState
    }

    public struct UserFields: Codable, Sendable, Equatable {
        public let fields: [String: FieldRule]
        public let custom: [CustomField]
    }

    public struct CountryRestriction: Codable, Sendable, Equatable {
        /// `all` or `only_listed`.
        public let mode: String
        public let countries: [String]
    }

    public let id: String
    public let name: String
    public let region: String
    public let signIn: SignInMethods
    public let providers: Providers
    public let userFields: UserFields
    public let countryRestriction: CountryRestriction
    /// Users live in their country's region: hosts per region and the
    /// country → region map. `nil` on servers without regions.
    public let regions: Regions?

    /// Where users are stored: `hosts` maps a region (`EU`, `TR`) to its
    /// host, `countries` maps a country code to its region, and every other
    /// country goes to `default`.
    public struct Regions: Codable, Sendable, Equatable {
        public let hosts: [String: String]
        public let countries: [String: String]
        public let `default`: String
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case region
        case signIn = "sign_in"
        case providers
        case userFields = "user_fields"
        case countryRestriction = "country_restriction"
        case regions
    }

    /// `off`, `optional` or `required` for a built-in or custom field;
    /// `off` when the application does not know the field.
    public func fieldMode(_ key: String) -> String {
        if let rule = userFields.fields[key] { return rule.mode }
        return userFields.custom.first(where: { $0.key == key })?.mode ?? "off"
    }
}

/// The query of the page Google sign-in returned to, read by
/// `parseGoogleRedirect(_:expectedState:)`.
public enum GoogleRedirect: Sendable, Equatable {
    /// `fox_code`, and `fox_region` (the region that issued the code): pass
    /// both to `exchangeGoogleCode(_:region:)`.
    case code(String, state: String?, region: String?)
    /// `fox_status=country_required` with `fox_ticket`: ask the user's
    /// country, then call `completeGoogleSignUp(ticket:country:)`.
    case countryRequired(ticket: String, state: String?)
    /// `fox_error`, e.g. `access_denied`: the sign-in did not finish.
    case error(String, state: String?)
}

/// Reads the URL Google sign-in returned to (for example the callback URL
/// of `ASWebAuthenticationSession`). Returns `nil` when `url` is not a Fox
/// Login return (no `fox_code`, `fox_status` or `fox_error`).
///
/// When you passed a `state` to `googleSignInURL`, pass the same value as
/// `expectedState`: a different `state` throws `FoxLoginError` with code
/// `invalid_state`.
public func parseGoogleRedirect(_ url: URL, expectedState: String? = nil) throws -> GoogleRedirect? {
    var query: [String: String] = [:]
    for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
        query[item.name] = item.value ?? ""
    }
    guard query["fox_code"] != nil || query["fox_status"] != nil || query["fox_error"] != nil else { return nil }
    let state = query["state"]
    if let expectedState, state != expectedState {
        throw FoxLoginError(status: 400, code: "invalid_state", message: "The sign-in did not start in this app. Start again.")
    }
    if let error = query["fox_error"] { return .error(error, state: state) }
    if query["fox_status"] == "country_required" { return .countryRequired(ticket: query["fox_ticket"] ?? "", state: state) }
    let region = query["fox_region"].flatMap { $0.isEmpty ? nil : $0 }
    return .code(query["fox_code"] ?? "", state: state, region: region)
}

/// A `TokenPair` plus the signed-in user, decoded straight from `sign_up/verify`,
/// `sign_in` and `token` responses.
struct SessionPayload: Decodable {
    let user: FoxUser
    let sessionId: String
    let accessToken: String
    let refreshToken: String
    let tokenType: String
    let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case user
        case sessionId = "session_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }

    var tokenPair: TokenPair {
        TokenPair(sessionId: sessionId, accessToken: accessToken, refreshToken: refreshToken, tokenType: tokenType, expiresIn: expiresIn)
    }
}

/// The raw wire shape of a sign-in response: either a `SessionPayload`, or
/// `{"status":"mfa_required","mfa_token":...}`.
enum SignInResponsePayload: Decodable {
    case mfaRequired(mfaToken: String)
    case session(SessionPayload)

    private enum CodingKeys: String, CodingKey {
        case status
        case mfaToken = "mfa_token"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let status = try container.decodeIfPresent(String.self, forKey: .status), status == "mfa_required" {
            self = .mfaRequired(mfaToken: try container.decode(String.self, forKey: .mfaToken))
        } else {
            self = .session(try SessionPayload(from: decoder))
        }
    }
}

/// What is actually persisted in `SessionStorage`.
struct StoredSession: Codable, Sendable {
    /// Host of the user's region: refresh, sign-out and profile calls go there.
    let host: String?
    let user: FoxUser
    let refreshToken: String
    let accessToken: String
    let expiresAtMillis: Int64

    enum CodingKeys: String, CodingKey {
        case host
        case user
        case refreshToken = "refresh_token"
        case accessToken = "access_token"
        case expiresAtMillis = "expires_at"
    }
}

/// The fields `checkAvailability(field:value:)` can check. Email addresses
/// are never checked this way, so nobody can find out which addresses have
/// accounts.
public enum AvailabilityField: String, Sendable, Equatable {
    case username
    case phone
}

/// The answer of `checkAvailability(field:value:)`: `value` is the
/// normalised form (e.g. a phone number in E.164) and `available` tells
/// whether it is still free in the application (all regions).
public struct Availability: Codable, Sendable, Equatable {
    public let field: String
    public let value: String
    public let available: Bool

    public init(field: String, value: String, available: Bool) {
        self.field = field
        self.value = value
        self.available = available
    }
}

/// `POST /v1/client/locate`: the region (and its host) an address signs in at.
struct LocateResponse: Decodable {
    let region: String
    let host: String
}

// MARK: - Request bodies

struct SignUpRequest: Encodable {
    let email: String
    let password: String
    let country: String
    let name: String?
    let profile: [String: JSONValue]?
}

struct CheckRequest: Encodable {
    let field: String
    let value: String
}

struct UpdateProfileRequest: Encodable {
    let name: String?
    let profile: [String: JSONValue]?
}

struct GoogleCodeRequest: Encodable {
    let code: String
}

struct GoogleCompleteRequest: Encodable {
    let ticket: String
    let country: String
}

struct VerifySignUpRequest: Encodable {
    let email: String
    let code: String
}

struct SignInRequest: Encodable {
    let email: String
    let password: String
}

struct RefreshRequest: Encodable {
    let refreshToken: String
    enum CodingKeys: String, CodingKey { case refreshToken = "refresh_token" }
}

struct SignOutRequest: Encodable {
    let refreshToken: String
    enum CodingKeys: String, CodingKey { case refreshToken = "refresh_token" }
}

struct EmailRequest: Encodable {
    let email: String
}

struct SignInWithCodeRequest: Encodable {
    let email: String
    let code: String
}

struct ConfirmPasswordResetRequest: Encodable {
    let email: String
    let code: String
    let password: String
}

struct VerifyMfaRequest: Encodable {
    let mfaToken: String
    let code: String
    enum CodingKeys: String, CodingKey {
        case mfaToken = "mfa_token"
        case code
    }
}

// MARK: - Error envelope

struct ErrorEnvelope: Decodable {
    struct Body: Decodable {
        let code: String?
        let message: String?
        let region: String?
        let retryable: Bool?
        let details: [String: JSONValue]?
    }
    let error: Body?
}

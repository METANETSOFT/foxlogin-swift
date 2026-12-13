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
    /// The user's labels. Each value is `.string` or an `.array` of `.string`
    /// (a label group with `selection: multiple` holds a list); see
    /// ``label(_:)`` and ``labelValues(_:)`` for typed reads.
    public let labels: [String: JSONValue]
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
        labels: [String: JSONValue],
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

    /// The label `key` when it has a single value; `nil` when the user does
    /// not have it or it is a list.
    public func label(_ key: String) -> String? {
        if case .string(let value)? = labels[key] {
            return value
        }
        return nil
    }

    /// Every value of the label `key`: one element for a single value, the
    /// elements of a list, nothing when the user does not have it.
    public func labelValues(_ key: String) -> [String] {
        switch labels[key] {
        case .string(let value)?:
            return [value]
        case .array(let items)?:
            return items.compactMap { item -> String? in
                if case .string(let value) = item {
                    return value
                }
                return nil
            }
        default:
            return []
        }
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
/// `signInWithSms`, `confirmPasswordReset`, social sign-in, passkeys, hosted
/// pages…): either the user is signed in, or a second factor is needed.
/// Nothing is stored for `.mfaRequired` / `.mfaSetupRequired`.
public enum SignInResult: Sendable, Equatable {
    /// The user is signed in; the session has been stored.
    case signedIn(FoxUser)
    /// The account has two-factor authentication on. Call
    /// `verifyMfa(mfaToken:code:factor:)` with this token and the user's
    /// code. `factors` lists what the user can finish with: `totp`, `sms`,
    /// `passkey` (empty when the server did not say).
    case mfaRequired(mfaToken: String, factors: [String] = [])
    /// The application requires 2FA and this user has none yet: show the QR
    /// code from `setupTotp(mfaToken:)`, then `enableTotp(code:mfaToken:)`
    /// signs in (or `setupSmsMfa` / `enableSmsMfa`). `factors` lists what
    /// the user may set up.
    case mfaSetupRequired(mfaToken: String, factors: [String] = [])
}

/// The answer of `checkIp()`: the visitor's IP country (`nil` when unknown)
/// and whether the application lets them sign up / sign in from there.
public struct IpCheck: Codable, Sendable, Equatable {
    public let country: String?
    public let signUpAllowed: Bool
    public let signInAllowed: Bool
    /// Whether the application checks the IP country at all.
    public let ipCheck: Bool

    enum CodingKeys: String, CodingKey {
        case country
        case signUpAllowed = "sign_up_allowed"
        case signInAllowed = "sign_in_allowed"
        case ipCheck = "ip_check"
    }

    public init(country: String?, signUpAllowed: Bool, signInAllowed: Bool, ipCheck: Bool) {
        self.country = country
        self.signUpAllowed = signUpAllowed
        self.signInAllowed = signInAllowed
        self.ipCheck = ipCheck
    }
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
        /// Sign-in with an emailed link (`sendMagicLink`); `nil` on older servers.
        public let magicLink: Bool?
        /// Whether users can sign in with their username instead of their
        /// email (`signIn(identifier:password:)`); `nil` on servers before
        /// contract 0.11.
        public let username: Bool?

        enum CodingKeys: String, CodingKey {
            case password
            case emailCode = "email_code"
            case magicLink = "magic_link"
            case username
        }
    }

    public struct ProviderState: Codable, Sendable, Equatable {
        public let enabled: Bool
    }

    public struct Providers: Codable, Sendable, Equatable {
        public let google: ProviderState
        public let microsoft: ProviderState?
        public let github: ProviderState?
        public let apple: ProviderState?
    }

    /// `mode`: `public`, or `invitation_only` (hide the sign-up form; people
    /// join with `acceptInvitation`).
    public struct SignUpSettings: Codable, Sendable, Equatable {
        public let mode: String
    }

    /// `method`: `code`, or `link` (`startPasswordReset` emails a link to
    /// your reset page).
    public struct PasswordResetSettings: Codable, Sendable, Equatable {
        public let method: String
    }

    public struct PasskeySettings: Codable, Sendable, Equatable {
        public let enabled: Bool
        /// The WebAuthn relying party id, when sent.
        public let rpId: String?

        enum CodingKeys: String, CodingKey {
            case enabled
            case rpId = "rp_id"
        }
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
    /// `nil` on servers before contract 0.10; see `signUpMode`.
    public let signUp: SignUpSettings?
    /// `nil` on servers before contract 0.10; see `passwordResetMethod`.
    public let passwordReset: PasswordResetSettings?
    /// Whether passkeys are on; `nil` on servers before contract 0.10.
    public let passkeys: PasskeySettings?

    /// `public` or `invitation_only`.
    public var signUpMode: String { signUp?.mode ?? "public" }

    /// `code` or `link`.
    public var passwordResetMethod: String { passwordReset?.method ?? "code" }

    /// The social providers that are on, from `google`, `microsoft`,
    /// `github` and `apple`.
    public var enabledProviders: [String] {
        var out: [String] = []
        if providers.google.enabled { out.append("google") }
        if providers.microsoft?.enabled == true { out.append("microsoft") }
        if providers.github?.enabled == true { out.append("github") }
        if providers.apple?.enabled == true { out.append("apple") }
        return out
    }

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
        case signUp = "sign_up"
        case passwordReset = "password_reset"
        case passkeys
    }

    /// `off`, `optional` or `required` for a built-in or custom field;
    /// `off` when the application does not know the field.
    public func fieldMode(_ key: String) -> String {
        if let rule = userFields.fields[key] { return rule.mode }
        return userFields.custom.first(where: { $0.key == key })?.mode ?? "off"
    }
}

/// A `TokenPair` plus the signed-in user, decoded straight from `sign_up/verify`,
/// `sign_in` and `token` responses.
package struct SessionPayload: Decodable {
    package let user: FoxUser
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

    package var tokenPair: TokenPair {
        TokenPair(sessionId: sessionId, accessToken: accessToken, refreshToken: refreshToken, tokenType: tokenType, expiresIn: expiresIn)
    }
}

/// The raw wire shape of a sign-in response: either a `SessionPayload`, or
/// `{"status":"mfa_required" | "mfa_setup_required","mfa_token":...,"factors":[...]}`.
enum SignInResponsePayload: Decodable {
    case mfaRequired(mfaToken: String, factors: [String])
    case mfaSetupRequired(mfaToken: String, factors: [String])
    case session(SessionPayload)

    private enum CodingKeys: String, CodingKey {
        case status
        case mfaToken = "mfa_token"
        case factors
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decodeIfPresent(String.self, forKey: .status)
        let factors: [String]? = try? container.decodeIfPresent([String].self, forKey: .factors)
        if status == "mfa_required" {
            self = .mfaRequired(mfaToken: try container.decode(String.self, forKey: .mfaToken), factors: factors ?? [])
        } else if status == "mfa_setup_required" {
            self = .mfaSetupRequired(mfaToken: try container.decode(String.self, forKey: .mfaToken), factors: factors ?? [])
        } else {
            self = .session(try SessionPayload(from: decoder))
        }
    }
}

/// What is actually persisted in `SessionStorage`.
struct StoredSession: Codable, Sendable {
    /// A host a region named for this account with `409 wrong_region`
    /// (`hostRegion` is set then). Without `hostRegion` it is the host the
    /// sign-in went to, kept by older versions and not used: calls after
    /// sign-in go to the host of the account's region.
    let host: String?
    var hostRegion: String? = nil
    let user: FoxUser
    let refreshToken: String
    let accessToken: String
    let expiresAtMillis: Int64
    /// The session id (`ses_…`), for the hosted sign-out page; `nil` in
    /// sessions stored by older versions.
    let sessionId: String?

    enum CodingKeys: String, CodingKey {
        case host
        case hostRegion = "host_region"
        case user
        case refreshToken = "refresh_token"
        case accessToken = "access_token"
        case expiresAtMillis = "expires_at"
        case sessionId = "session_id"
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

/// The region of a user and its host, from `locate(username:)`.
public struct LocatedRegion: Sendable, Equatable {
    /// `EU`, `TR`, ...
    public let region: String
    /// The region's host, e.g. `https://tr.auth.foxlogin.app`.
    public let host: String

    public init(region: String, host: String) {
        self.region = region
        self.host = host
    }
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

struct VerifySignUpRequest: Encodable {
    let email: String
    let code: String
}

struct SignInRequest: Encodable {
    let email: String
    let password: String
}

struct IdentifierSignInRequest: Encodable {
    let identifier: String
    let password: String
}

struct UsernameRequest: Encodable {
    let username: String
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

struct PasswordResetRequest: Encodable {
    let email: String
    let redirectURL: String?
    enum CodingKeys: String, CodingKey {
        case email
        case redirectURL = "redirect_url"
    }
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
    let factor: String?
    enum CodingKeys: String, CodingKey {
        case mfaToken = "mfa_token"
        case code
        case factor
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

// MARK: - Contract 0.10

/// `{"status": ...}`, the answer of the calls that send something.
struct StatusResponse: Decodable {
    let status: String?
}

struct StartSignUpRequest: Encodable {
    let email: String
    let country: String
}

struct CompleteSignUpRequest: Encodable {
    let email: String
    let code: String
    let password: String
    let name: String?
    let profile: [String: JSONValue]?
}

package struct PhoneRequest: Encodable {
    package let phone: String
    package init(phone: String) { self.phone = phone }
}

package struct TokenRequest: Encodable {
    package let token: String
    package init(token: String) { self.token = token }
}

struct TokenPasswordRequest: Encodable {
    let token: String
    let password: String
}

package struct MfaTokenRequest: Encodable {
    package let mfaToken: String
    package init(mfaToken: String) { self.mfaToken = mfaToken }
    enum CodingKeys: String, CodingKey { case mfaToken = "mfa_token" }
}

struct EmptyRequest: Encodable {}

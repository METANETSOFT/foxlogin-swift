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

/// The query of the page Google sign-in returned to, read by
/// `parseGoogleRedirect(_:expectedState:)`.
public enum GoogleRedirect: Sendable, Equatable {
    /// `fox_code`, and `fox_region` (the region that issued the code): pass
    /// both to `exchangeGoogleCode(_:region:)`.
    case code(String, state: String?, region: String?)
    /// `fox_status=country_required` with `fox_ticket`: ask the user's
    /// country, then call `completeGoogleSignUp(ticket:country:)`.
    case countryRequired(ticket: String, state: String?)
    /// `fox_status=profile_required`: the application requires fields Google
    /// does not give (`fields`, from `fox_fields`, e.g. `["username"]`).
    /// Ask for them, and for the country when `country` (`fox_country`) is
    /// `nil`, then call `completeGoogleSignUp(ticket:country:profile:)`.
    case profileRequired(ticket: String, fields: [String], country: String?, state: String?)
    /// `fox_error`, e.g. `access_denied`: the sign-in did not finish.
    case error(String, state: String?)
    /// `fox_magic`: the token of an emailed sign-in link, and `fox_region`.
    /// Pass both to `signInWithMagicLink(token:region:)`.
    case magicLink(token: String, region: String?)
}

/// Reads the URL a social sign-in (or an emailed sign-in link) returned to,
/// for example the callback URL of `ASWebAuthenticationSession`. Returns
/// `nil` when `url` is not a Fox Login return (no `fox_code`, `fox_status`,
/// `fox_error` or `fox_magic`).
///
/// When you passed a `state` to `oauthSignInURL`, pass the same value as
/// `expectedState`: a different `state` throws `FoxLoginError` with code
/// `invalid_state`. Sign-in links carry no state, so it is not checked for
/// them.
public func parseGoogleRedirect(_ url: URL, expectedState: String? = nil) throws -> GoogleRedirect? {
    var query: [String: String] = [:]
    for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] where query[item.name] == nil {
        query[item.name] = item.value ?? ""
    }
    guard query["fox_code"] != nil || query["fox_status"] != nil || query["fox_error"] != nil || query["fox_magic"] != nil else {
        return nil
    }
    if let magic = query["fox_magic"], !magic.isEmpty {
        return .magicLink(token: magic, region: query["fox_region"].flatMap { $0.isEmpty ? nil : $0 })
    }
    let state = query["state"]
    if let expectedState, state != expectedState {
        throw FoxLoginError(status: 400, code: "invalid_state", message: "The sign-in did not start in this app. Start again.")
    }
    if let error = query["fox_error"] { return .error(error, state: state) }
    if query["fox_status"] == "country_required" { return .countryRequired(ticket: query["fox_ticket"] ?? "", state: state) }
    if query["fox_status"] == "profile_required" {
        let fields = (query["fox_fields"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
        let country = query["fox_country"].flatMap { $0.isEmpty ? nil : $0 }
        return .profileRequired(ticket: query["fox_ticket"] ?? "", fields: fields, country: country, state: state)
    }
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

struct GoogleCodeRequest: Encodable {
    let code: String
}

struct GoogleCompleteRequest: Encodable {
    let ticket: String
    let country: String?
    let profile: [String: JSONValue]?
}

struct PhoneRequest: Encodable {
    let phone: String
}

struct SmsVerifyRequest: Encodable {
    let phone: String
    let code: String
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

/// The social sign-in providers `oauthSignInURL(provider:…)` accepts.
public let socialProviders = ["google", "microsoft", "github", "apple"]

/// The hosted pages `hostedSignInURL(…)` can open.
public let hostedPages = ["sign-in", "sign-up", "reset-password"]

/// What `handleRedirect(_:expectedState:)` found in a return URL.
public enum RedirectResult: Sendable, Equatable {
    /// A code or sign-in link was exchanged.
    case completed(SignInResult)
    /// A new social user whose country is needed: ask for it, then
    /// `completeGoogleSignUp(ticket:country:)`.
    case countryRequired(ticket: String)
    /// A new social user who must fill in `fields` (and the country when
    /// `country` is `nil`), then `completeGoogleSignUp(ticket:country:profile:)`.
    case profileRequired(ticket: String, fields: [String], country: String?)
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

/// A PKCE pair for the hosted pages: put `challenge` in the URL, keep
/// `verifier` secret until `exchangeHostedCode`.
public struct Pkce: Sendable, Equatable, CustomStringConvertible {
    public let verifier: String
    public let challenge: String

    public init(verifier: String, challenge: String) {
        self.verifier = verifier
        self.challenge = challenge
    }

    public var description: String { "Pkce(challenge: \(challenge))" }
}

/// What an invitation token (`fox_invitation` in the emailed link) stands
/// for, from `lookupInvitation(token:)`.
public struct InvitationInfo: Decodable, Sendable, Equatable {
    public struct Application: Decodable, Sendable, Equatable {
        public let id: String
        public let name: String
    }

    /// `allowed`: password sign-in is on. `required`: the account needs a password.
    public struct PasswordRule: Decodable, Sendable, Equatable {
        public let allowed: Bool
        public let required: Bool
    }

    /// `pending`.
    public let status: String
    public let application: Application
    public let email: String
    public let country: String?
    public let name: String?
    /// Profile values the invitation already sets.
    public let profile: [String: JSONValue]
    public let inviterName: String?
    /// Labels the user will get; a value is a string or a list of strings.
    public let labels: [String: JSONValue]
    public let redirectURL: String?
    public let expiresAt: String?
    public let password: PasswordRule
    /// The application's user fields.
    public let userFields: AppConfig.UserFields?

    enum CodingKeys: String, CodingKey {
        case status
        case application
        case email
        case country
        case name
        case profile
        case inviterName = "inviter_name"
        case labels
        case redirectURL = "redirect_url"
        case expiresAt = "expires_at"
        case password
        case userFields = "user_fields"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? ""
        application = try c.decode(Application.self, forKey: .application)
        email = try c.decode(String.self, forKey: .email)
        country = try c.decodeIfPresent(String.self, forKey: .country)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        profile = try c.decodeIfPresent([String: JSONValue].self, forKey: .profile) ?? [:]
        inviterName = try c.decodeIfPresent(String.self, forKey: .inviterName)
        labels = try c.decodeIfPresent([String: JSONValue].self, forKey: .labels) ?? [:]
        redirectURL = try c.decodeIfPresent(String.self, forKey: .redirectURL)
        expiresAt = try c.decodeIfPresent(String.self, forKey: .expiresAt)
        password = try c.decodeIfPresent(PasswordRule.self, forKey: .password) ?? PasswordRule(allowed: false, required: false)
        userFields = try c.decodeIfPresent(AppConfig.UserFields.self, forKey: .userFields)
    }
}

/// `{"status": ...}`, the answer of the calls that send something.
struct StatusResponse: Decodable {
    let status: String?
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

struct PasskeyList: Decodable {
    let data: [Passkey]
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

struct TokenRequest: Encodable {
    let token: String
}

struct TokenPasswordRequest: Encodable {
    let token: String
    let password: String
}

struct StepUpRequest: Encodable {
    let password: String?
    let code: String?
}

struct AcceptInvitationRequest: Encodable {
    let token: String
    let password: String?
    let name: String?
    let profile: [String: JSONValue]?
}

struct MagicLinkRequest: Encodable {
    let email: String
    let redirectURI: String
    enum CodingKeys: String, CodingKey {
        case email
        case redirectURI = "redirect_uri"
    }
}

struct MfaTokenRequest: Encodable {
    let mfaToken: String
    enum CodingKeys: String, CodingKey { case mfaToken = "mfa_token" }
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

struct EmptyRequest: Encodable {}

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

struct HostedTokenRequest: Encodable {
    let code: String
    let codeVerifier: String
    let redirectURI: String
    enum CodingKeys: String, CodingKey {
        case code
        case codeVerifier = "code_verifier"
        case redirectURI = "redirect_uri"
    }
}

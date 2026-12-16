import Foundation

/// One sign-in identifier of a user (an email address, a phone number in
/// E.164 or a username), from `listIdentifiers()` and `FoxUser.identifiers`.
public struct FoxIdentifier: Codable, Sendable, Equatable {
    public let id: String
    /// `email`, `phone` or `username`.
    public let kind: String
    public let value: String
    public let verified: Bool
    /// When the value was verified (RFC 3339); `nil` when it is not.
    public let verifiedAt: String?
    /// Whether this is the primary value of its kind.
    public let primary: Bool
    /// `user`, `owner`, `social`, `import` or `guest` (older guest sign-ups).
    public let source: String?
    /// `active`, `pending` or `quarantined`.
    public let state: String?
    public let createdAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case kind
        case value
        case verified
        case verifiedAt = "verified_at"
        case primary
        case source
        case state
        case createdAt = "created_at"
    }

    public init(
        id: String,
        kind: String,
        value: String,
        verified: Bool,
        verifiedAt: String? = nil,
        primary: Bool,
        source: String? = nil,
        state: String? = nil,
        createdAt: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.value = value
        self.verified = verified
        self.verifiedAt = verifiedAt
        self.primary = primary
        self.source = source
        self.state = state
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        kind = try c.decode(String.self, forKey: .kind)
        value = try c.decode(String.self, forKey: .value)
        verifiedAt = try c.decodeIfPresent(String.self, forKey: .verifiedAt)
        verified = try c.decodeIfPresent(Bool.self, forKey: .verified) ?? (verifiedAt != nil)
        primary = try c.decodeIfPresent(Bool.self, forKey: .primary) ?? false
        source = try c.decodeIfPresent(String.self, forKey: .source)
        state = try c.decodeIfPresent(String.self, forKey: .state)
        createdAt = try c.decodeIfPresent(String.self, forKey: .createdAt)
    }
}

/// A Fox Login end user.
///
/// A user signs in with an email address, a phone number or a username;
/// each of them may be missing (`email` is `nil` for an account without
/// one). `email`, `phone` and `username` are the primary value of each kind;
/// `identifiers` (when the server sends it) lists every value.
public struct FoxUser: Codable, Sendable, Equatable {
    public let id: String
    public let region: String
    /// The primary email; `nil` when the account has none.
    public let email: String?
    public let emailVerified: Bool
    /// The primary phone number (E.164); `nil` when the account has none.
    public let phone: String?
    public let phoneVerified: Bool
    /// The primary username; `nil` when the account has none.
    public let username: String?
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
    /// Every sign-in identifier, when the server sends them.
    public let identifiers: [FoxIdentifier]?
    /// Whether identifier changes are frozen (a disputed change); `nil`
    /// when the server did not say.
    public let frozen: Bool?
    /// A pending identifier change (management API user object); opaque.
    public let identifierChange: JSONValue?

    enum CodingKeys: String, CodingKey {
        case id
        case region
        case email
        case emailVerified = "email_verified"
        case phone
        case phoneVerified = "phone_verified"
        case username
        case name
        case country
        case status
        case labels
        case createdAt = "created_at"
        case lastSignInAt = "last_sign_in_at"
        case profile
        case identifiers
        case frozen
        case identifierChange = "identifier_change"
    }

    public init(
        id: String,
        region: String,
        email: String?,
        emailVerified: Bool,
        name: String?,
        country: String,
        status: String,
        labels: [String: JSONValue],
        createdAt: String,
        lastSignInAt: String?,
        profile: [String: JSONValue]? = nil,
        phone: String? = nil,
        phoneVerified: Bool = false,
        username: String? = nil,
        identifiers: [FoxIdentifier]? = nil,
        frozen: Bool? = nil,
        identifierChange: JSONValue? = nil
    ) {
        self.id = id
        self.region = region
        self.email = email
        self.emailVerified = emailVerified
        self.phone = phone
        self.phoneVerified = phoneVerified
        self.username = username
        self.name = name
        self.country = country
        self.status = status
        self.labels = labels
        self.createdAt = createdAt
        self.lastSignInAt = lastSignInAt
        self.profile = profile
        self.identifiers = identifiers
        self.frozen = frozen
        self.identifierChange = identifierChange
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        region = try c.decodeIfPresent(String.self, forKey: .region) ?? ""
        email = try c.decodeIfPresent(String.self, forKey: .email)
        emailVerified = try c.decodeIfPresent(Bool.self, forKey: .emailVerified) ?? false
        phone = try c.decodeIfPresent(String.self, forKey: .phone)
        phoneVerified = try c.decodeIfPresent(Bool.self, forKey: .phoneVerified) ?? false
        username = try c.decodeIfPresent(String.self, forKey: .username)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        country = try c.decodeIfPresent(String.self, forKey: .country) ?? ""
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? "active"
        labels = try c.decodeIfPresent([String: JSONValue].self, forKey: .labels) ?? [:]
        createdAt = try c.decodeIfPresent(String.self, forKey: .createdAt) ?? ""
        lastSignInAt = try c.decodeIfPresent(String.self, forKey: .lastSignInAt)
        profile = try c.decodeIfPresent([String: JSONValue].self, forKey: .profile)
        identifiers = try c.decodeIfPresent([FoxIdentifier].self, forKey: .identifiers)
        frozen = try c.decodeIfPresent(Bool.self, forKey: .frozen)
        identifierChange = try c.decodeIfPresent(JSONValue.self, forKey: .identifierChange)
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
    /// The sign-in is right but the account still owes something before it
    /// is a full session (`status: "requirements"`): missing user fields
    /// (`data_required`), a required identifier missing or unverified
    /// (`verification_required`), or a second factor to set up
    /// (`mfa_setup_required`). Nothing is stored as signed in; the client
    /// keeps `requirementsToken`, which works only for `getProfile`,
    /// `updateProfile`, identifier changes and `completeRequirements()`.
    case requirements(SignInRequirements)
}

/// What a sign-in with `status: "requirements"` still owes.
public struct SignInRequirements: Sendable, Equatable {
    /// One identifier value the account has to verify.
    public struct PendingVerification: Codable, Sendable, Equatable {
        public let id: String
        public let kind: String
        public let value: String

        public init(id: String, kind: String, value: String) {
            self.id = id
            self.kind = kind
            self.value = value
        }
    }

    /// `data_required`, `mfa_setup_required` and/or `verification_required`.
    public let requirements: [String]
    /// The required user fields that are missing (`data_required`).
    public let fields: [String]
    /// The required identifier kinds (`email`, `phone`, `username`) the
    /// account has none of (`data_required`).
    public let identifiers: [String]
    /// Values to verify (`verification_required`).
    public let verify: [PendingVerification]
    /// The whole `details` object as sent.
    public let details: [String: JSONValue]
    /// The restricted token: send it as `Authorization: Bearer` to the
    /// calls that meet the requirements (the SDK does this by itself).
    public let requirementsToken: String
    /// Seconds the restricted token is valid.
    public let expiresIn: Int?
    /// The account, when the server sent it.
    public let user: FoxUser?

    public init(
        requirements: [String],
        fields: [String] = [],
        identifiers: [String] = [],
        verify: [PendingVerification] = [],
        details: [String: JSONValue] = [:],
        requirementsToken: String,
        expiresIn: Int? = nil,
        user: FoxUser? = nil
    ) {
        self.requirements = requirements
        self.fields = fields
        self.identifiers = identifiers
        self.verify = verify
        self.details = details
        self.requirementsToken = requirementsToken
        self.expiresIn = expiresIn
        self.user = user
    }
}

/// The answer of `signUp(_:)` with explicit identifiers: a code was sent
/// (`verification_sent`, by `email` or `phone` — finish with
/// `verifySignUp(_:code:)`), or a username-only sign-up signed in at once.
public enum SignUpOutcome: Sendable, Equatable {
    case verificationSent(channel: String)
    case completed(SignInResult)
}

/// How a call names the account: an `email`, a `phone` (E.164), a
/// `username`, or what the user typed in a sign-in box (`identifier`: the
/// server decides which kind it is).
public enum FoxIdentifierInput: Sendable, Equatable {
    case email(String)
    case phone(String)
    case username(String)
    case identifier(String)

    /// The body key the server reads: `email`, `phone`, `username` or `identifier`.
    public var key: String {
        switch self {
        case .email: return "email"
        case .phone: return "phone"
        case .username: return "username"
        case .identifier: return "identifier"
        }
    }

    /// The value as given.
    public var value: String {
        switch self {
        case .email(let v), .phone(let v), .username(let v), .identifier(let v): return v
        }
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
/// `required`; the server's alias `on` reads as `optional`) and whether the
/// user may change it later. `email` is a field too.
public struct FieldRule: Codable, Sendable, Equatable {
    public let mode: String
    public let editable: Bool
}

extension FieldRule {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = normalizeFieldMode(try c.decodeIfPresent(String.self, forKey: .mode))
        editable = try c.decodeIfPresent(Bool.self, forKey: .editable) ?? true
    }
}

/// `on` → `optional`; a missing mode → `off`.
func normalizeFieldMode(_ mode: String?) -> String {
    guard let mode, !mode.isEmpty else { return "off" }
    return mode == "on" ? "optional" : mode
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
    /// When the field was turned off (RFC 3339), `nil` while it is on. A
    /// custom field can be deleted only after it has been off for 30 days
    /// (else `422 custom_field_not_deletable`).
    public let offSince: String?

    enum CodingKeys: String, CodingKey {
        case key
        case label
        case type
        case mode
        case editable
        case options
        case offSince = "off_since"
    }
}

extension CustomField {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        key = try c.decode(String.self, forKey: .key)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? key
        type = try c.decodeIfPresent(String.self, forKey: .type) ?? "text"
        mode = normalizeFieldMode(try c.decodeIfPresent(String.self, forKey: .mode))
        editable = try c.decodeIfPresent(Bool.self, forKey: .editable) ?? true
        options = try c.decodeIfPresent([String].self, forKey: .options)
        offSince = try c.decodeIfPresent(String.self, forKey: .offSince)
    }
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
        /// SMS sign-in (the phone number is an identifier); `nil` on older servers.
        public let sms: Bool?

        enum CodingKeys: String, CodingKey {
            case password
            case emailCode = "email_code"
            case magicLink = "magic_link"
            case username
            case sms
        }
    }

    /// Which identifiers sign-up takes and how (`GET /v1/client/app`
    /// `identifiers`): `email`, `phone` and `username` are `off`, `optional`
    /// or `required`; `defaultCallingCode` (digits, e.g. `"90"`) turns a
    /// national number typed in the sign-in box into `+<code>…`. A `guest`
    /// key from older servers is ignored.
    public struct IdentifierSettings: Codable, Sendable, Equatable {
        public let email: String
        public let phone: String
        public let username: String
        public let defaultCallingCode: String?

        enum CodingKeys: String, CodingKey {
            case email
            case phone
            case username
            case defaultCallingCode = "default_calling_code"
        }

        public init(email: String, phone: String, username: String, defaultCallingCode: String? = nil) {
            self.email = email
            self.phone = phone
            self.username = username
            self.defaultCallingCode = defaultCallingCode
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            email = normalizeFieldMode(try c.decodeIfPresent(String.self, forKey: .email))
            phone = normalizeFieldMode(try c.decodeIfPresent(String.self, forKey: .phone))
            username = normalizeFieldMode(try c.decodeIfPresent(String.self, forKey: .username))
            let code = try c.decodeIfPresent(String.self, forKey: .defaultCallingCode)
            defaultCallingCode = (code?.isEmpty ?? true) ? nil : code
        }
    }

    public struct ProviderState: Codable, Sendable, Equatable {
        public let enabled: Bool
        /// Apple only: sign-in works only in the iOS app (native sign-in);
        /// web pages hide the button. `false` when not sent.
        public let nativeOnly: Bool

        enum CodingKeys: String, CodingKey {
            case enabled
            case nativeOnly = "native_only"
        }

        public init(enabled: Bool, nativeOnly: Bool = false) {
            self.enabled = enabled
            self.nativeOnly = nativeOnly
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try c.decode(Bool.self, forKey: .enabled)
            nativeOnly = try c.decodeIfPresent(Bool.self, forKey: .nativeOnly) ?? false
        }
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
    /// Which identifiers sign-up takes and the default calling code; `nil` on servers before flexible identifiers (email only).
    public let identifiers: IdentifierSettings?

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
        case identifiers
    }

    /// `off`, `optional` or `required` for `email`, `phone` or `username`:
    /// from `identifiers`, else the user fields (an older server: email is
    /// required).
    public func identifierMode(_ kind: String) -> String {
        if let identifiers {
            switch kind {
            case "email": return identifiers.email
            case "phone": return identifiers.phone
            case "username": return identifiers.username
            default: return "off"
            }
        }
        if kind == "email" { return userFields.fields["email"]?.mode ?? "required" }
        return fieldMode(kind)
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

/// The raw wire shape of a sign-in response: either a `SessionPayload`,
/// `{"status":"mfa_required" | "mfa_setup_required","mfa_token":...,"factors":[...]}`,
/// or a restricted session with `{"status":"requirements","requirements":[…],
/// "details":{…},"requirements_token":…}`.
package enum SignInResponsePayload: Decodable {
    case mfaRequired(mfaToken: String, factors: [String])
    case mfaSetupRequired(mfaToken: String, factors: [String])
    case requirements(SignInRequirements)
    case session(SessionPayload)

    private enum CodingKeys: String, CodingKey {
        case status
        case mfaToken = "mfa_token"
        case factors
        case requirements
        case details
        case requirementsToken = "requirements_token"
        case accessToken = "access_token"
        case expiresIn = "expires_in"
        case user
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decodeIfPresent(String.self, forKey: .status)
        let factors: [String]? = try? container.decodeIfPresent([String].self, forKey: .factors)
        if status == "mfa_required" {
            self = .mfaRequired(mfaToken: try container.decode(String.self, forKey: .mfaToken), factors: factors ?? [])
        } else if status == "mfa_setup_required" {
            self = .mfaSetupRequired(mfaToken: try container.decode(String.self, forKey: .mfaToken), factors: factors ?? [])
        } else if status == "requirements" {
            let list = (try? container.decodeIfPresent([String].self, forKey: .requirements)) ?? []
            let details = (try? container.decodeIfPresent([String: JSONValue].self, forKey: .details)) ?? [:]
            let token = try container.decodeIfPresent(String.self, forKey: .requirementsToken)
                ?? container.decode(String.self, forKey: .accessToken)
            let expiresIn = try? container.decodeIfPresent(Int.self, forKey: .expiresIn)
            let user = try? container.decodeIfPresent(FoxUser.self, forKey: .user)
            self = .requirements(Self.owed(list: list, details: details, token: token, expiresIn: expiresIn, user: user))
        } else {
            self = .session(try SessionPayload(from: decoder))
        }
    }

    /// Reads `details` (`fields`, `identifiers`, `verify`) into `SignInRequirements`.
    package static func owed(
        list: [String],
        details: [String: JSONValue],
        token: String,
        expiresIn: Int?,
        user: FoxUser?
    ) -> SignInRequirements {
        func strings(_ key: String) -> [String] {
            guard case .array(let items)? = details[key] else { return [] }
            return items.compactMap { $0.stringValue }
        }
        var verify: [SignInRequirements.PendingVerification] = []
        if case .array(let items)? = details["verify"] {
            for item in items {
                guard case .object(let o) = item,
                      let id = o["id"]?.stringValue, let kind = o["kind"]?.stringValue else { continue }
                verify.append(.init(id: id, kind: kind, value: o["value"]?.stringValue ?? ""))
            }
        }
        return SignInRequirements(
            requirements: list,
            fields: strings("fields"),
            identifiers: strings("identifiers"),
            verify: verify,
            details: details,
            requirementsToken: token,
            expiresIn: expiresIn,
            user: user
        )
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

struct IdentifierRequest: Encodable {
    let identifier: String
}

struct IdentifierCodeRequest: Encodable {
    let identifier: String
    let code: String
}

/// `{"status": "verification_sent", "channel": "email" | "phone"}`.
struct ChannelStatusResponse: Decodable {
    let status: String?
    let channel: String?
}

/// The input of `signUp(_:)`: at least one of `email`, `phone` (E.164) and
/// `username`, plus the country (the account's region). `password` is
/// optional where the application allows accounts without one. `profile`
/// holds the application's other user fields.
public struct SignUpInput: Sendable, Equatable {
    public var email: String?
    public var phone: String?
    public var username: String?
    public var password: String?
    public var country: String
    public var name: String?
    public var profile: [String: JSONValue]?

    public init(
        email: String? = nil,
        phone: String? = nil,
        username: String? = nil,
        password: String? = nil,
        country: String,
        name: String? = nil,
        profile: [String: JSONValue]? = nil
    ) {
        self.email = email
        self.phone = phone
        self.username = username
        self.password = password
        self.country = country
        self.name = name
        self.profile = profile
    }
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

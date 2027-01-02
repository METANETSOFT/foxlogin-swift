import Foundation
import Crypto
import FoxLoginFrontend
import FoxLoginPkce
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Social sign-in (Google, Microsoft, GitHub, Apple) and its return page: product
// `FoxLoginSocial`. Linked only when imported (`import FoxLoginSocial`, or `import FoxLogin`).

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
    /// Pass both to `signInWithMagicLink(token:region:)` of the client that
    /// asked for the link.
    case magicLink(token: String, region: String?)
    /// `fox_status=email_code_required` with `fox_ticket` and `fox_region`:
    /// the provider did not verify the email. Send a code to it with
    /// `startSocialEmailCode(ticket:region:)`, then
    /// `finishSocialEmailCode(ticket:code:country:region:)`.
    case emailCodeRequired(ticket: String, region: String?, state: String?)
    /// `fox_status=social_link_ready` with `fox_ticket` and `fox_region`: a
    /// signed-in user linked a social account in the browser. Finish with
    /// `finishSocialLink(ticket:region:)`.
    case socialLinkReady(ticket: String, region: String?, state: String?)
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
    if query["fox_status"] == "email_code_required" || query["fox_status"] == "social_link_ready" {
        let ticket = query["fox_ticket"] ?? ""
        let region = query["fox_region"].flatMap { $0.isEmpty ? nil : $0 }
        return query["fox_status"] == "email_code_required"
            ? .emailCodeRequired(ticket: ticket, region: region, state: state)
            : .socialLinkReady(ticket: ticket, region: region, state: state)
    }
    if query["fox_status"] == "country_required" { return .countryRequired(ticket: query["fox_ticket"] ?? "", state: state) }
    if query["fox_status"] == "profile_required" {
        let fields = (query["fox_fields"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
        let country = query["fox_country"].flatMap { $0.isEmpty ? nil : $0 }
        return .profileRequired(ticket: query["fox_ticket"] ?? "", fields: fields, country: country, state: state)
    }
    let region = query["fox_region"].flatMap { $0.isEmpty ? nil : $0 }
    return .code(query["fox_code"] ?? "", state: state, region: region)
}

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
    /// The provider did not verify the email: `startSocialEmailCode(ticket:region:)`,
    /// then `finishSocialEmailCode(ticket:code:country:region:)`.
    case emailCodeRequired(ticket: String, region: String?)
    /// A social account was linked to the signed-in user in the browser:
    /// `finishSocialLink(ticket:region:)`.
    case socialLinkReady(ticket: String, region: String?)
}

/// The social sign-in providers `oauthSignInURL(provider:…)` accepts.
public let socialProviders = ["google", "microsoft", "github", "apple"]

struct GoogleCodeRequest: Encodable {
    let code: String
    let codeVerifier: String?
    enum CodingKeys: String, CodingKey {
        case code
        case codeVerifier = "code_verifier"
    }
}

struct TicketRequest: Encodable {
    let ticket: String
}

struct SocialEmailCodeRequest: Encodable {
    let ticket: String
    let code: String
    let country: String?
}

struct GoogleCompleteRequest: Encodable {
    let ticket: String
    let country: String?
    let profile: [String: JSONValue]?
}

extension FoxLoginFrontend {
    /// The URL that starts Google sign-in; open it with
    /// `ASWebAuthenticationSession`. `redirectURI` must be one of the
    /// application's redirect URLs. Fox Login picks the Google app itself
    /// (its own, or the application's own when set up in the dashboard), so
    /// the URL is the same in both modes. Read the return with
    /// `handleRedirect(_:expectedState:)` or
    /// `parseGoogleRedirect(_:expectedState:)`.
    public nonisolated func googleSignInURL(redirectURI: String, state: String? = nil, country: String? = nil, codeChallenge: String? = nil) -> URL {
        // "google" is always a valid provider, and a missing state is made here: with
        // `codeChallenge` and no `state` the return cannot be checked and is refused.
        // swiftlint:disable:next force_try
        try! oauthSignInURL(provider: "google", redirectURI: redirectURI, state: (state?.isEmpty ?? true) && codeChallenge != nil ? Self.createPkce().verifier : state, country: country, codeChallenge: codeChallenge)
    }

    /// The URL that starts a social sign-in with `provider`: `google`,
    /// `microsoft`, `github` or `apple` (any other throws `invalid_provider`,
    /// status 0, `details["field"]` `"provider"`). The return is read like
    /// Google's — `handleRedirect(_:expectedState:)` — and
    /// `exchangeGoogleCode` / `completeGoogleSignUp` work for every provider.
    public nonisolated func oauthSignInURL(provider: String, redirectURI: String, state: String? = nil, country: String? = nil, codeChallenge: String? = nil) throws -> URL {
        guard socialProviders.contains(provider) else {
            throw FoxLoginError(
                status: 0,
                code: "invalid_provider",
                message: "Provider must be one of: google, microsoft, github, apple.",
                details: ["field": "provider"]
            )
        }
        // state and PKCE are mandatory. Without `codeChallenge` the SDK makes both (or uses your
        // state), keeps them 15 minutes and reuses a live pair, so one URL per button stays valid.
        var sentState = (state?.isEmpty ?? true) ? nil : state
        var challenge = codeChallenge
        if challenge == nil {
            let kept = socialPending.live
            let value = sentState ?? kept?.state ?? Self.createPkce().verifier
            let pkce = Self.createPkce()
            let verifier = kept?.verifier ?? pkce.verifier
            socialPending.set(.init(state: value, verifier: verifier, at: Date()))
            sentState = value
            challenge = Self.pkceChallenge(of: verifier)
        }
        guard let sentState, let challenge else {
            throw FoxLoginError(status: 0, code: "invalid_state", message: "Pass state together with codeChallenge.")
        }
        var items = [
            ("publishable_key", publishableKey),
            ("redirect_uri", redirectURI),
            ("state", sentState),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ]
        if let country, !country.isEmpty { items.append(("country", country)) }
        let operation = provider == "google" ? "oauth.google.start" : "oauth.start"
        let path = (try? Discovery.fill(discovery.operation(operation)?.path ?? "/v1/oauth/{provider}/start", params: ["provider": provider]))
            ?? "/v1/oauth/\(Self.pathSegment(provider))/start"
        return Self.url(entryHost + path, query: items)
    }

    /// Exchanges the `fox_code` from the Google sign-in return for a session.
    /// Pass the `region` from `GoogleRedirect.code` (`fox_region`): the code
    /// was issued by the user's region, which may not be the entry one.
    /// Resolves to `.signedIn` or `.mfaRequired`, like `signIn`.
    @discardableResult
    public func exchangeGoogleCode(_ code: String, region: String? = nil, codeVerifier: String? = nil) async throws -> SignInResult {
        let verifier = codeVerifier ?? socialPending.live?.verifier
        var host = await resolvedEntryHost()
        if let region, !region.isEmpty { host = await hostOf(region) }
        let result = try await completeSignIn("client.oauth.token", body: GoogleCodeRequest(code: code, codeVerifier: verifier), host: host)
        if codeVerifier == nil { socialPending.set(nil) }
        return result
    }

    /// New Google user (`.countryRequired` / `.profileRequired`): creates
    /// the account and signs in. `country` is needed unless the redirect
    /// carried one; `profile` holds the required fields from
    /// `.profileRequired` (and optional ones). A `profile["phone"]` that is
    /// not an international number throws `invalid_field` before anything is
    /// sent; server field errors (`missing_field`, `invalid_field`,
    /// `field_taken`) can be fixed and sent again with the same ticket.
    /// `region`: the region that issued the ticket, when it was not the entry
    /// one (the `region` passed to `finishSocialEmailCode`).
    @discardableResult
    public func completeGoogleSignUp(ticket: String, country: String? = nil, profile: [String: JSONValue]? = nil, region: String? = nil) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        var host: String?
        if let region, !region.isEmpty { host = await hostOf(region) }
        return try await completeSignIn("client.oauth.complete", body: GoogleCompleteRequest(ticket: ticket, country: country, profile: profile), host: host)
    }

    /// Reads the URL a social sign-in returned to and finishes what it can:
    /// a `fox_code` is exchanged (`.completed`); a new social user needs the
    /// country (`.countryRequired`) or profile fields (`.profileRequired`). A
    /// `fox_error` throws `FoxLoginError` with that code and the message
    /// "The sign-in did not finish (…)." (`retryable` is false for
    /// `access_denied` and `email_not_verified`). Returns `nil` when `url` is
    /// not a social return, also for an emailed sign-in link (`fox_magic`):
    /// that is `handleMagicLinkRedirect(_:)` of `FoxLoginMagicLink`, and
    /// `handleRedirect(_:expectedState:)` of `FoxLogin` reads both.
    /// `expectedState` is checked like in `parseGoogleRedirect(_:expectedState:)`.
    public func handleSocialRedirect(_ url: URL, expectedState: String? = nil, codeVerifier: String? = nil) async throws -> RedirectResult? {
        let expected = expectedState ?? socialPending.live?.state
        guard let redirect = try parseGoogleRedirect(url, expectedState: expected) else { return nil }
        // A provider's own error is reported as it is, and a ready account link needs the signed-in
        // user who started it; nothing else passes without a state.
        switch redirect {
        case .magicLink, .error, .socialLinkReady:
            break
        default:
            if expected == nil {
                throw FoxLoginError(status: 400, code: "invalid_state", message: "The sign-in did not start in this app. Start again.")
            }
        }
        return try await finishSocialRedirect(redirect, codeVerifier: codeVerifier)
    }

    package func finishSocialRedirect(_ redirect: GoogleRedirect, codeVerifier: String? = nil) async throws -> RedirectResult? {
        switch redirect {
        case .magicLink:
            return nil
        case .error(let code, _):
            throw FoxLoginError(
                status: 400,
                code: code,
                message: "The sign-in did not finish (\(code)).",
                retryable: code != "access_denied" && code != "email_not_verified"
            )
        case .profileRequired(let ticket, let fields, let country, _):
            return .profileRequired(ticket: ticket, fields: fields, country: country)
        case .countryRequired(let ticket, _):
            return .countryRequired(ticket: ticket)
        case .emailCodeRequired(let ticket, let region, _):
            return .emailCodeRequired(ticket: ticket, region: region)
        case .socialLinkReady(let ticket, let region, _):
            return .socialLinkReady(ticket: ticket, region: region)
        case .code(let code, _, let region):
            if code.isEmpty { return nil }
            let result = try await exchangeGoogleCode(code, region: region, codeVerifier: codeVerifier)
            return .completed(result)
        }
    }
}

// MARK: - Native sign-in (an ID token from the device's own account sheet)

/// The nonce of one native sign-in. Give `hashed` to the provider (Sign in
/// with Apple's `ASAuthorizationAppleIDRequest.nonce`, Google's `nonce`), so
/// it ends up in the ID token; send `raw` to `signInWithIdToken`. Fox Login
/// checks that the token carries the SHA-256 of `raw`. Make a new one for
/// every sign-in; each works once.
public struct NativeNonce: Sendable, Equatable, CustomStringConvertible {
    public let raw: String
    public let hashed: String

    public init(raw: String, hashed: String) {
        self.raw = raw
        self.hashed = hashed
    }

    /// A new random nonce (32 bytes, base64url) and its SHA-256.
    public static func create() -> NativeNonce {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &generator) }
        let raw = Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return NativeNonce(raw: raw, hashed: sha256Hex(raw))
    }

    /// SHA-256 of `value` in lowercase hex: what the provider must put in the token.
    public static func sha256Hex(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public var description: String { "NativeNonce(hashed: \(hashed))" }
}

/// What `signInWithIdToken(provider:idToken:nonce:…)` answers.
public enum NativeSignInResult: Sendable, Equatable {
    /// Signed in, or a second factor is needed: as from any other sign-in.
    case completed(SignInResult)
    /// A new user: ask for the country, then `completeGoogleSignUp(ticket:country:)`.
    case countryRequired(ticket: String)
    /// The provider's verified email belongs to an existing account and
    /// nobody is signed in. The person proves the account is theirs at
    /// `region` (`POST /v1/client/oauth/link/start` and `/v1/client/oauth/link`
    /// with `ticket`), or signs in the way they used before.
    case linkRequired(ticket: String, region: String?)
    /// The provider did not verify the email: send a code to it with
    /// `startSocialEmailCode(ticket:region:)`, then
    /// `finishSocialEmailCode(ticket:code:country:region:)`.
    case emailCodeRequired(ticket: String, region: String?)
}

/// The providers `signInWithIdToken` accepts.
public let nativeProviders = ["google", "apple"]

struct NativeSignInRequest: Encodable {
    let provider: String
    let idToken: String
    let nonce: String
    let country: String?
    let profile: [String: JSONValue]?
    let name: String?
    enum CodingKeys: String, CodingKey {
        case provider
        case idToken = "id_token"
        case nonce, country, profile, name
    }
}

struct NativeStatus: Decodable {
    let status: String?
    let ticket: String?
    let region: String?
}

extension FoxLoginFrontend {
    /// Signs in with an ID token the app got on the device, without a browser.
    ///
    /// - Apple: Sign in with Apple (`ASAuthorizationAppleIDProvider`) with
    ///   `request.nonce = nonce.hashed`; pass the credential's `identityToken`
    ///   as UTF-8 text, and the name it gave (only the first time) as `name`.
    /// - Google: the token of the Google Sign-In SDK, or of Credential Manager
    ///   on Android, requested with `nonce.hashed`.
    ///
    /// `provider` is `google` or `apple`; `nonce` is `NativeNonce.raw`.
    /// `country` creates a new user at once (else `.countryRequired`);
    /// `profile` holds the application's user fields for a new user. The
    /// application must list the app's client IDs (Google) or bundle IDs
    /// (Apple) in the dashboard, else the server answers
    /// `provider_not_configured`. A token that is not for this application,
    /// has expired or carries another nonce throws `invalid_id_token`; a
    /// nonce used before throws `nonce_used`. Another provider throws
    /// `invalid_provider` (status 0) before anything is sent.
    public func signInWithIdToken(
        provider: String,
        idToken: String,
        nonce: String,
        country: String? = nil,
        profile: [String: JSONValue]? = nil,
        name: String? = nil
    ) async throws -> NativeSignInResult {
        guard nativeProviders.contains(provider) else {
            throw FoxLoginError(status: 0, code: "invalid_provider", message: "Native sign-in takes google or apple.")
        }
        try Self.checkProfilePhone(profile)
        let trimmedName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let body = NativeSignInRequest(
            provider: provider,
            idToken: idToken,
            nonce: nonce,
            country: country,
            profile: profile,
            name: (trimmedName?.isEmpty ?? true) ? nil : trimmedName
        )
        let host = await resolvedEntryHost()
        let data = try await send("client.oauth.native", body: body, host: host)
        return try await nativeAnswer(data, host: host)
    }

    /// A sign-in answer that may also be `country_required`, `link_required`
    /// or `email_code_required` (each with a ticket).
    func nativeAnswer(_ data: Data, host: String) async throws -> NativeSignInResult {
        if let answer = try? JSONDecoder().decode(NativeStatus.self, from: data), let ticket = answer.ticket {
            if answer.status == "country_required" { return .countryRequired(ticket: ticket) }
            if answer.status == "link_required" { return .linkRequired(ticket: ticket, region: answer.region) }
            if answer.status == "email_code_required" { return .emailCodeRequired(ticket: ticket, region: answer.region) }
        }
        return .completed(try await handleSignIn(data, host: host))
    }
}


// MARK: - Unverified social email: a code to the provider's address

/// What `startSocialEmailCode(ticket:region:)` answers: `status` is
/// `code_sent`, and `email` the masked address the code went to.
public struct SocialEmailCodeSent: Decodable, Sendable, Equatable {
    public let status: String
    public let email: String?

    public init(status: String, email: String?) {
        self.status = status
        self.email = email
    }

    enum CodingKeys: String, CodingKey {
        case status, email
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? "code_sent"
        email = try c.decodeIfPresent(String.self, forKey: .email)
    }
}

extension FoxLoginFrontend {
    /// The host of a ticket's region (`fox_region`), else the entry host.
    func ticketHost(_ region: String?) async -> String {
        if let region, !region.isEmpty { return await hostOf(region) }
        return await resolvedEntryHost()
    }

    /// The provider did not verify the email (`.emailCodeRequired`): emails
    /// a six-digit code to that address (`POST /v1/client/oauth/email_code/start`)
    /// at `region` (`fox_region`). The ticket lives 15 minutes and takes at
    /// most 3 codes (then `rate_limited`, 429); a wrong or expired ticket
    /// throws `invalid_code` (400).
    @discardableResult
    public func startSocialEmailCode(ticket: String, region: String? = nil) async throws -> SocialEmailCodeSent {
        let host = await ticketHost(region)
        let data = try await send("client.oauth.email_code.start", body: TicketRequest(ticket: ticket), host: host)
        return try decoder.decode(SocialEmailCodeSent.self, from: data)
    }

    /// Finishes `.emailCodeRequired` with the emailed code
    /// (`POST /v1/client/oauth/email_code`). The email then counts as
    /// verified: an existing account with it is linked and signed in, else a
    /// new user is created. Returns `.completed` (signed in or a second
    /// factor), `.countryRequired` (finish with
    /// `completeGoogleSignUp(ticket:country:region:)`) or `.linkRequired`
    /// (the account lives in another region). A wrong or expired code throws
    /// `invalid_code` (400); also `email_in_use_other_method` (409),
    /// `account_banned` / `account_locked` (403).
    @discardableResult
    public func finishSocialEmailCode(ticket: String, code: String, country: String? = nil, region: String? = nil) async throws -> NativeSignInResult {
        let host = await ticketHost(region)
        let body = SocialEmailCodeRequest(ticket: ticket, code: code, country: (country?.isEmpty ?? true) ? nil : country)
        let data = try await send("client.oauth.email_code", body: body, host: host)
        return try await nativeAnswer(data, host: host)
    }
}

// MARK: - Social accounts of the signed-in user

/// A social account linked to the signed-in user.
public struct SocialAccount: Codable, Sendable, Equatable {
    /// `google`, `microsoft`, `github`, `apple`, …
    public let provider: String
    /// The provider account's email, when it gave one.
    public let email: String?
    public let linkedAt: String?
    public let lastUsedAt: String?

    enum CodingKeys: String, CodingKey {
        case provider
        case email
        case linkedAt = "linked_at"
        case lastUsedAt = "last_used_at"
    }

    public init(provider: String, email: String?, linkedAt: String?, lastUsedAt: String?) {
        self.provider = provider
        self.email = email
        self.linkedAt = linkedAt
        self.lastUsedAt = lastUsedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        provider = try c.decode(String.self, forKey: .provider)
        email = try c.decodeIfPresent(String.self, forKey: .email)
        linkedAt = try c.decodeIfPresent(String.self, forKey: .linkedAt)
        lastUsedAt = try c.decodeIfPresent(String.self, forKey: .lastUsedAt)
    }
}

/// What `startSocialLink(provider:redirectURI:state:)` answers: open `url`
/// (for example in `ASWebAuthenticationSession`) within `expiresIn` seconds.
public struct SocialLinkStart: Decodable, Sendable, Equatable {
    public let url: URL
    public let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case url
        case expiresIn = "expires_in"
    }

    public init(url: URL, expiresIn: Int) {
        self.url = url
        self.expiresIn = expiresIn
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try c.decode(String.self, forKey: .url)
        guard let url = URL(string: raw) else {
            throw DecodingError.dataCorruptedError(forKey: .url, in: c, debugDescription: "Not a URL")
        }
        self.url = url
        expiresIn = try c.decodeIfPresent(Int.self, forKey: .expiresIn) ?? 0
    }
}

struct SocialAccountList: Decodable {
    let data: [SocialAccount]
}

struct SocialLinkStartRequest: Encodable {
    let redirectUri: String
    let state: String?
    enum CodingKeys: String, CodingKey {
        case redirectUri = "redirect_uri"
        case state
    }
}

struct SocialLinkNativeRequest: Encodable {
    let provider: String
    let idToken: String
    let nonce: String
    enum CodingKeys: String, CodingKey {
        case provider
        case idToken = "id_token"
        case nonce
    }
}

extension FoxLoginFrontend {
    /// The signed-in user's linked social accounts
    /// (`GET /v1/client/social_accounts`).
    public func listSocialAccounts() async throws -> [SocialAccount] {
        let data = try await authed("client.social_accounts.list")
        return try decoder.decode(SocialAccountList.self, from: data).data
    }

    /// Starts linking a `provider` account to the signed-in user
    /// (`POST /v1/client/social_accounts/{provider}/start`). Open the
    /// returned `url`; the browser comes back to `redirectURI` with
    /// `fox_status=social_link_ready` (`.socialLinkReady` from
    /// `handleRedirect`), then call `finishSocialLink(ticket:region:)`. Needs
    /// a recent sign-in: `403 reauthentication_required` with
    /// `details["factors"]` — step up and call again. Also
    /// `provider_disabled`, `provider_not_configured`, `apple_native_only`
    /// (422) and `redirect_uri_not_allowed` (400). Another provider throws
    /// `invalid_provider` (status 0) before anything is sent.
    public func startSocialLink(provider: String, redirectURI: String, state: String? = nil) async throws -> SocialLinkStart {
        guard socialProviders.contains(provider) else {
            throw FoxLoginError(
                status: 0,
                code: "invalid_provider",
                message: "Provider must be one of: google, microsoft, github, apple.",
                details: ["field": "provider"]
            )
        }
        // Kept so that the redirect handler accepts the return; a link has no verifier.
        var sentState = state ?? ""
        if sentState.isEmpty { sentState = Self.createPkce().verifier }
        let body = try encode(SocialLinkStartRequest(redirectUri: redirectURI, state: sentState))
        let data = try await authed("client.social_accounts.start", params: ["provider": provider], body: body)
        let start = try decoder.decode(SocialLinkStart.self, from: data)
        socialPending.set(.init(state: sentState, verifier: nil, at: Date()))
        return start
    }

    /// Finishes `.socialLinkReady` (`POST /v1/client/social_accounts/finish`)
    /// as the user who started it, at `region` (`fox_region`) when given.
    /// Returns the linked account. Throws `invalid_code` (400, the ticket),
    /// `not_this_account` (403), `social_account_in_use` (409: that provider
    /// account belongs to another user) or `reauthentication_required` (403).
    @discardableResult
    public func finishSocialLink(ticket: String, region: String? = nil) async throws -> SocialAccount {
        let body = try encode(TicketRequest(ticket: ticket))
        let data: Data
        if let region, !region.isEmpty {
            let token = try await requireToken()
            let host = await hostOf(region)
            data = try await call("client.social_accounts.finish", host: host, bearer: token, body: body)
        } else {
            data = try await authed("client.social_accounts.finish", body: body)
        }
        return try decoder.decode(SocialAccount.self, from: data)
    }

    /// Links a Google or Apple account to the signed-in user with an ID token
    /// got on the device (`POST /v1/client/social_accounts/native`); `nonce`
    /// is `NativeNonce.raw`, as for `signInWithIdToken`. Throws
    /// `invalid_id_token` (401), `nonce_used` (409), `social_account_in_use`
    /// (409) or `reauthentication_required` (403). Another provider throws
    /// `invalid_provider` (status 0) before anything is sent.
    @discardableResult
    public func linkSocialNative(provider: String, idToken: String, nonce: String) async throws -> SocialAccount {
        guard nativeProviders.contains(provider) else {
            throw FoxLoginError(status: 0, code: "invalid_provider", message: "Native sign-in takes google or apple.")
        }
        let body = try encode(SocialLinkNativeRequest(provider: provider, idToken: idToken, nonce: nonce))
        let data = try await authed("client.social_accounts.native", body: body)
        return try decoder.decode(SocialAccount.self, from: data)
    }

    /// Unlinks the signed-in user's `provider` account
    /// (`DELETE /v1/client/social_accounts/{provider}`). Throws `not_found`
    /// (404) when none is linked, `last_sign_in_method` (409) when it is the
    /// account's only way to sign in, or `reauthentication_required` (403).
    public func unlinkSocialAccount(provider: String) async throws {
        _ = try await authed("client.social_accounts.delete", params: ["provider": provider])
    }
}

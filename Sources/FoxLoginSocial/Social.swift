import Foundation
import FoxLoginFrontend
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

/// The social sign-in providers `oauthSignInURL(provider:…)` accepts.
public let socialProviders = ["google", "microsoft", "github", "apple"]

struct GoogleCodeRequest: Encodable {
    let code: String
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
    public nonisolated func googleSignInURL(redirectURI: String, state: String? = nil, country: String? = nil) -> URL {
        // "google" is always a valid provider.
        // swiftlint:disable:next force_try
        try! oauthSignInURL(provider: "google", redirectURI: redirectURI, state: state, country: country)
    }

    /// The URL that starts a social sign-in with `provider`: `google`,
    /// `microsoft`, `github` or `apple` (any other throws `invalid_provider`,
    /// status 0, `details["field"]` `"provider"`). The return is read like
    /// Google's — `handleRedirect(_:expectedState:)` — and
    /// `exchangeGoogleCode` / `completeGoogleSignUp` work for every provider.
    public nonisolated func oauthSignInURL(provider: String, redirectURI: String, state: String? = nil, country: String? = nil) throws -> URL {
        guard socialProviders.contains(provider) else {
            throw FoxLoginError(
                status: 0,
                code: "invalid_provider",
                message: "Provider must be one of: google, microsoft, github, apple.",
                details: ["field": "provider"]
            )
        }
        var items = [
            ("publishable_key", publishableKey),
            ("redirect_uri", redirectURI),
        ]
        if let state, !state.isEmpty { items.append(("state", state)) }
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
    public func exchangeGoogleCode(_ code: String, region: String? = nil) async throws -> SignInResult {
        var host = await resolvedEntryHost()
        if let region, !region.isEmpty { host = await hostOf(region) }
        return try await completeSignIn("client.oauth.token", body: GoogleCodeRequest(code: code), host: host)
    }

    /// New Google user (`.countryRequired` / `.profileRequired`): creates
    /// the account and signs in. `country` is needed unless the redirect
    /// carried one; `profile` holds the required fields from
    /// `.profileRequired` (and optional ones). A `profile["phone"]` that is
    /// not an international number throws `invalid_field` before anything is
    /// sent; server field errors (`missing_field`, `invalid_field`,
    /// `field_taken`) can be fixed and sent again with the same ticket.
    @discardableResult
    public func completeGoogleSignUp(ticket: String, country: String? = nil, profile: [String: JSONValue]? = nil) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        return try await completeSignIn("client.oauth.complete", body: GoogleCompleteRequest(ticket: ticket, country: country, profile: profile))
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
    public func handleSocialRedirect(_ url: URL, expectedState: String? = nil) async throws -> RedirectResult? {
        guard let redirect = try parseGoogleRedirect(url, expectedState: expectedState) else { return nil }
        return try await finishSocialRedirect(redirect)
    }

    /// Finishes a parsed social return; `nil` for a sign-in link or an empty code.
    package func finishSocialRedirect(_ redirect: GoogleRedirect) async throws -> RedirectResult? {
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
        case .code(let code, _, let region):
            if code.isEmpty { return nil }
            let result = try await exchangeGoogleCode(code, region: region)
            return .completed(result)
        }
    }
}

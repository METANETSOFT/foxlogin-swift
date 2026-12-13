import Crypto
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// End-user client for Fox Login: sign-up, sign-in and sessions.
///
/// One instance per application:
///
/// ```swift
/// let fox = try FoxLoginClient(publishableKey: "pk_live_eu_...")
/// try await fox.signUp(email: email, password: password, country: "TR")
/// switch try await fox.verifySignUp(email: email, code: code) {
/// case .signedIn(let user): print("signed in as \(user.email)")
/// case .mfaRequired(let mfaToken, _): _ = try await fox.verifyMfa(mfaToken: mfaToken, code: totpCode)
/// case .mfaSetupRequired(let mfaToken, _): _ = try await fox.setupTotp(mfaToken: mfaToken)
/// }
/// let token = try await fox.getToken() // send to your backend as Bearer
/// ```
///
/// Users are stored in the region of their country (Türkiye → TR, every
/// other country → EU). The client sends each call to the right region by
/// itself: sign-up to the country's region, sign-in and codes to the region
/// that has the address, session calls (refresh, sign-out, 2FA, profile) to
/// the user's region.
///
/// `FoxLoginClient` is an actor: every method (and the `state`/`user`
/// properties) is isolated to it, so calls from different tasks are safe
/// without extra locking. Concurrent `getToken()` callers share a single
/// in-flight refresh.
public actor FoxLoginClient {
    /// The resolved entry host, e.g. `https://eu.auth.foxlogin.app`.
    public nonisolated let baseURL: URL

    private let publishableKey: String
    private let storage: SessionStorage
    private let transport: FoxLoginTransport
    private let storageKey: String
    private let decoder: JSONDecoder
    private let encoder: JSONEncoder
    /// Region (upper-cased) → host, from the `regionHosts` option.
    private let hostOverrides: [String: String]
    /// Whether `baseURL` was passed (then it is the entry host whatever the
    /// discovery document says).
    private let explicitBaseURL: Bool
    /// The discovery document: hosts and paths (SDK contract 0.11).
    let discovery: Discovery

    private var session: StoredSession?
    private var loadTask: Task<Void, Never>?
    private var refreshTask: Task<String?, Error>?
    private var configTask: Task<AppConfig, Error>?
    private var continuations: [UUID: AsyncStream<AuthState>.Continuation] = [:]
    /// Email (trimmed, lower-cased) → host of its region, from sign-up or `locate`.
    private var emailHosts: [String: String] = [:]
    /// MFA token → host that issued it.
    private var mfaHosts: [String: String] = [:]

    /// Creates a client for the application behind `publishableKey`.
    ///
    /// The region — and therefore `baseURL` — is read from the key unless
    /// `baseURL` overrides it (tests, self-hosting). `regionHosts` overrides
    /// the host of a region, e.g. `["EU": URL(string: "http://localhost:8081")!,
    /// "TR": URL(string: "http://localhost:8082")!]`. `storage` defaults to
    /// an in-memory `MemorySessionStorage`. `transport` is injectable for
    /// tests (see `FoxLoginTransport`).
    ///
    /// Hosts and paths come from the discovery document
    /// (`/.well-known/foxlogin-configuration`), fetched on first use from
    /// the entry host or from `discoveryURL`. Without `baseURL` and
    /// `discoveryURL`, the `FOXLOGIN_BASE_URL` environment variable (the
    /// deployment root, e.g. `https://api-staging.foxlogin.app`) names where
    /// the document is read, and its host is trusted; region hosts then come
    /// from the document. A document is used only when
    /// every host it names is `https` under `foxlogin.app`, an entry of
    /// `allowedHosts` (`"auth.example.com"`, `"http://localhost"`), or the
    /// host of `baseURL`, `discoveryURL` or a `regionHosts` value. `http` is
    /// accepted only for `localhost` and `127.0.0.1`, and only when one of
    /// those names it with `http`.
    public init(
        publishableKey: String,
        baseURL: URL? = nil,
        regionHosts: [String: URL] = [:],
        storage: SessionStorage = MemorySessionStorage(),
        transport: FoxLoginTransport = URLSessionTransport(),
        discoveryURL: URL? = nil,
        allowedHosts: [String] = []
    ) throws {
        self.publishableKey = publishableKey
        self.explicitBaseURL = baseURL != nil
        if let baseURL {
            self.baseURL = Self.stripTrailingSlash(baseURL)
        } else {
            let region = try regionFromPublishableKey(publishableKey)
            guard let url = URL(string: "https://\(region).auth.foxlogin.app") else {
                throw FoxLoginError(status: 0, code: "invalid_publishable_key", message: "Could not build a host from region \(region)")
            }
            self.baseURL = url
        }
        var overrides: [String: String] = [:]
        for (region, url) in regionHosts {
            overrides[region.uppercased()] = Self.stripTrailingSlash(url).absoluteString
        }
        self.hostOverrides = overrides
        var explicit = overrides.map(\.value)
        if let baseURL { explicit.append(baseURL.absoluteString) }
        if let discoveryURL { explicit.append(discoveryURL.absoluteString) }
        // FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
        // then come from the document. Explicit options win.
        let environmentBase = baseURL == nil && discoveryURL == nil ? foxLoginBaseURLFromEnvironment() : nil
        if let environmentBase { explicit.append(environmentBase.absoluteString) }
        self.discovery = Discovery(
            documentURL: Discovery.documentURL(for: discoveryURL ?? environmentBase ?? self.baseURL),
            transport: transport,
            storage: storage,
            policy: HostPolicy(allowed: allowedHosts, explicit: explicit)
        )
        self.storage = storage
        self.transport = transport
        let prefixLength = min(24, publishableKey.count)
        self.storageKey = "foxlogin:\(publishableKey.prefix(prefixLength))"

        self.decoder = JSONDecoder()
        self.encoder = JSONEncoder()
        self.loadTask = nil
    }

    private nonisolated static func stripTrailingSlash(_ url: URL) -> URL {
        var string = url.absoluteString
        while string.hasSuffix("/") {
            string.removeLast()
        }
        return URL(string: string) ?? url
    }

    private nonisolated static func stripTrailingSlash(_ host: String) -> String {
        var string = host
        while string.hasSuffix("/") {
            string.removeLast()
        }
        return string
    }

    /// The entry host: `baseURL` when it was passed, else the host the
    /// discovery document gives the publishable key's region (`baseURL`
    /// without a document).
    private nonisolated var entryHost: String {
        if !explicitBaseURL, let host = discovery.snapshot.value?.regions[entryRegion]?.host {
            return host
        }
        return baseURL.absoluteString
    }

    private func load() async {
        do {
            guard let raw = try await storage.get(storageKey) else { return }
            guard let data = raw.data(using: .utf8) else { return }
            self.session = try decoder.decode(StoredSession.self, from: data)
        } catch {
            try? await storage.remove(storageKey)
        }
    }

    /// Starts (once) and awaits the initial read of the stored session.
    /// Safe to call repeatedly and concurrently.
    private func ensureLoaded() async {
        if let loadTask {
            await loadTask.value
            return
        }
        let task = Task { await self.load() }
        loadTask = task
        await task.value
    }

    /// Resolves once the stored session has been read.
    public func ready() async {
        await ensureLoaded()
    }

    /// The current signed-in/signed-out state.
    public var state: AuthState {
        session.map { .signedIn($0.user) } ?? .signedOut
    }

    /// The signed-in user, or `nil`. Call `ready()` first after process start.
    public var user: FoxUser? {
        session?.user
    }

    /// An `AsyncStream` of `AuthState`, fired on sign-in, refresh, profile
    /// changes and sign-out. Each call returns a new, independent stream.
    public func changes() -> AsyncStream<AuthState> {
        AsyncStream { continuation in
            let id = UUID()
            continuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        continuations.removeValue(forKey: id)
    }

    private func emit() {
        let current = state
        for continuation in continuations.values {
            continuation.yield(current)
        }
    }

    // MARK: - Regions

    /// Host of a region: a `regionHosts` override, the discovery document,
    /// the application's map (`AppConfig.regions`), or
    /// `https://<region>.auth.foxlogin.app`.
    private func hostOf(_ region: String) async -> String {
        let r = region.uppercased()
        if let override = hostOverrides[r] { return override }
        if let host = await discovery.current()?.regions[r]?.host { return host }
        let config = try? await getAppConfig()
        if let host = config?.regions?.hosts[r] { return Self.stripTrailingSlash(host) }
        return "https://\(r.lowercased()).auth.foxlogin.app"
    }

    /// Where a new account of `region` signs up: its host, or the entry host
    /// when the discovery document lists the region with a status other than
    /// `active` (no new sign-ins there; the entry region answers or names
    /// the right one with `409 wrong_region`).
    private func signUpHost(_ region: String) async -> String {
        let r = region.uppercased()
        if hostOverrides[r] == nil, let status = await discovery.current()?.regions[r]?.status, status != "active" {
            return entryHost
        }
        return await hostOf(r)
    }

    /// Which region a country's users are stored in, e.g. `"TR"` for `"tr"`
    /// and `"EU"` for `"DE"`. Read from the application's map
    /// (`AppConfig.regions`); without it, Türkiye → `TR` and every other
    /// country → `EU`.
    public func regionForCountry(_ country: String) async -> String {
        let config = try? await getAppConfig()
        let c = country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if let regions = config?.regions {
            return regions.countries[c] ?? regions.default
        }
        return c == "TR" ? "TR" : "EU"
    }

    /// The region host where this address signs in (asks Fox Login once per
    /// address and caches it). Fox Login answers without telling whether the
    /// address has an account.
    private func hostForEmail(_ email: String) async throws -> String {
        let key = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return try await locatedHost(key: key, body: EmailRequest(email: email))
    }

    /// The region host of the user with this phone number (SMS sign-in).
    /// Asks Fox Login once per number and caches it; falls back to the entry
    /// host on servers without `locate`.
    private func hostForPhone(_ phone: String) async throws -> String {
        let key = "phone:\(normalizePhone(phone) ?? phone.trimmingCharacters(in: .whitespacesAndNewlines))"
        return try await locatedHost(key: key, body: PhoneRequest(phone: phone))
    }

    /// The region host where `identifier` signs in with a password: by
    /// username when it has no `@` and the application's
    /// `sign_in.username` is on, else by email.
    private func hostForIdentifier(_ identifier: String) async throws -> String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.contains("@"), (try? await getAppConfig())?.signIn.username == true {
            return try await locatedHost(key: "username:\(trimmed.lowercased())", body: UsernameRequest(username: trimmed))
        }
        return try await hostForEmail(trimmed)
    }

    /// Asks `locate` once per `key` and caches the host; the entry host on
    /// servers without `locate` (single region).
    private func locatedHost<Body: Encodable>(key: String, body: Body) async throws -> String {
        if let known = emailHosts[key] { return known }
        let located: LocateResponse
        do {
            let data = try await send("client.locate", body: body)
            located = try decoder.decode(LocateResponse.self, from: data)
        } catch let error as FoxLoginError where error.code == "rate_limited" || error.code == "invalid_publishable_key" {
            throw error
        } catch {
            return entryHost // older servers: single region
        }
        let host = hostOverrides[located.region.uppercased()] ?? Self.stripTrailingSlash(located.host)
        emailHosts[key] = host
        return host
    }

    /// The region (and its host) of the user with this username, from
    /// `POST /v1/client/locate`. Fox Login answers without telling whether
    /// the username exists. `signIn(identifier:password:)` does this by
    /// itself; call it only to show or pick the region yourself.
    public func locate(username: String) async throws -> LocatedRegion {
        let data = try await send("client.locate", body: UsernameRequest(username: username))
        let located: LocateResponse
        do {
            located = try decoder.decode(LocateResponse.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the region: \(error)")
        }
        let host = hostOverrides[located.region.uppercased()] ?? Self.stripTrailingSlash(located.host)
        return LocatedRegion(region: located.region, host: host)
    }

    /// Host of the region the signed-in account lives in: every call after
    /// sign-in (refresh, sign-out, profile, MFA, step-up, passkeys, SMS)
    /// goes there, whichever host the sign-in went to. The entry host when
    /// signed out.
    private func sessionHost() async -> String {
        await ensureLoaded()
        _ = await discovery.current()
        guard let current = session else { return entryHost }
        if let host = current.host, current.hostRegion != nil { return host }
        guard let region = Self.accountRegion(current) else { return current.host ?? entryHost }
        if let override = hostOverrides[region] { return override }
        // The entry region's host is `baseURL` (tests and self-hosting may override it).
        if region == entryRegion { return entryHost }
        return await hostOf(region)
    }

    /// The host of the region the signed-in user's account lives in (the
    /// entry host when signed out). For your own calls to the end-user API
    /// with `getToken()`.
    public func accountHost() async -> String {
        await sessionHost()
    }

    /// The region of the publishable key (`EU` for `pk_live_eu_…`); empty
    /// when the key does not name one.
    private nonisolated var entryRegion: String {
        Self.twoLetterRegion(after: "pk_live_", in: publishableKey)
            ?? Self.twoLetterRegion(after: "pk_test_", in: publishableKey)
            ?? ""
    }

    /// `pk_live_eu_…` with prefix `pk_live_` → `EU`; `nil` when it does not match.
    private nonisolated static func twoLetterRegion(after prefix: String, in value: String) -> String? {
        guard value.hasPrefix(prefix) else { return nil }
        let rest = value.dropFirst(prefix.count)
        guard rest.count > 3 else { return nil }
        let region = rest.prefix(2)
        let separator = rest.index(rest.startIndex, offsetBy: 2)
        guard rest[separator] == "_",
              region.allSatisfy({ $0.isASCII && $0.isLowercase && $0.isLetter }) else { return nil }
        return region.uppercased()
    }

    /// The region the signed-in account lives in: the user's `region`, else
    /// the `rgn` claim of the access token, else the region in the user id
    /// (`usr_tr_…`). `nil` when none names one.
    nonisolated static func accountRegion(_ session: StoredSession) -> String? {
        let fromUser = session.user.region.trimmingCharacters(in: .whitespacesAndNewlines)
        if !fromUser.isEmpty { return fromUser.uppercased() }
        if let rgn = rgnOfToken(session.accessToken) { return rgn }
        return twoLetterRegion(after: "usr_", in: session.user.id)
    }

    /// The `rgn` claim of a JWT (read, not verified); `nil` when it has none.
    nonisolated static func rgnOfToken(_ token: String) -> String? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        var b64 = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64),
              let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rgn = claims["rgn"] as? String,
              !rgn.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return rgn.uppercased()
    }

    /// A call after sign-in at the account's host; follows one
    /// `409 wrong_region` and remembers the host it names.
    private func atAccountHost(
        _ op: String,
        params: [String: String] = [:],
        query: [(String, String)] = [],
        bearer: String?,
        body: Data?
    ) async throws -> Data {
        do {
            let host = await sessionHost()
            return try await call(op, params: params, query: query, host: host, bearer: bearer, body: body)
        } catch let error as FoxLoginError {
            guard let next = wrongRegionHost(error) else { throw error }
            if let current = session {
                let region = (error.details["region"]?.stringValue ?? "").uppercased()
                let stored = StoredSession(
                    host: next,
                    hostRegion: region.isEmpty ? "?" : region,
                    user: current.user,
                    refreshToken: current.refreshToken,
                    accessToken: current.accessToken,
                    expiresAtMillis: current.expiresAtMillis,
                    sessionId: current.sessionId
                )
                session = stored
                if let data = try? encoder.encode(stored) {
                    try? await storage.set(storageKey, value: String(decoding: data, as: UTF8.self))
                }
            }
            return try await call(op, params: params, query: query, host: next, bearer: bearer, body: body)
        }
    }

    // MARK: - Sign-up and sign-in

    /// Always resolves, also when the address already has an account. Check
    /// email for a verification code next. `profile` holds the values of the
    /// application's user fields (see `getAppConfig()`).
    ///
    /// The sign-up goes to the region of `country`. A malformed email throws
    /// `FoxLoginError` with code `invalid_email` (status `0`, `details["field"]`
    /// `"email"`), and a `profile["phone"]` that is not an international
    /// number throws `invalid_field` (`details["field"]` `"phone"`) before
    /// anything is sent.
    public func signUp(
        email: String,
        password: String,
        country: String,
        name: String? = nil,
        profile: [String: JSONValue]? = nil
    ) async throws {
        guard isValidEmail(email) else {
            throw FoxLoginError(status: 0, code: "invalid_email", message: "Enter a valid email address.", details: ["field": "email"])
        }
        try Self.checkProfilePhone(profile)
        let body = SignUpRequest(email: email, password: password, country: country, name: name, profile: profile)
        // The user is stored in their country's region: send the sign-up to that region's host.
        let region = await regionForCountry(country)
        var host = await signUpHost(region)
        do {
            _ = try await send("client.sign_up", body: body, host: host)
        } catch let error as FoxLoginError where error.code == "wrong_region" && error.details["host"]?.stringValue != nil {
            let answered = (error.details["region"]?.stringValue ?? "").uppercased()
            host = hostOverrides[answered] ?? Self.stripTrailingSlash(error.details["host"]?.stringValue ?? entryHost)
            _ = try await send("client.sign_up", body: body, host: host)
        }
        emailHosts[email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] = host
    }

    /// The application's public configuration: name, region, which sign-in
    /// methods are on, the providers, the user fields the sign-up form
    /// should show (off / optional / required) and the regions. Fetched once
    /// and cached (a failed fetch is not cached).
    public func getAppConfig() async throws -> AppConfig {
        if let configTask {
            return try await configTask.value
        }
        let task = Task { try await self.fetchAppConfig() }
        configTask = task
        do {
            return try await task.value
        } catch {
            if configTask == task { configTask = nil }
            throw error
        }
    }

    private func fetchAppConfig() async throws -> AppConfig {
        let data = try await get("client.app")
        do {
            return try decoder.decode(AppConfig.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the app config: \(error)")
        }
    }

    /// The visitor's IP country and whether the application lets them sign
    /// up / sign in from there (dashboard: Login settings › General › only
    /// listed countries + IP check). Use it to explain before the form; the
    /// server enforces it anyway (`ip_country_not_allowed`, 403).
    ///
    /// ```swift
    /// let ip = try await fox.checkIp()
    /// if !ip.signUpAllowed { /* "Sign-up is not available in your country." */ }
    /// ```
    public func checkIp() async throws -> IpCheck {
        let data = try await get("client.ip")
        return try decoder.decode(IpCheck.self, from: data)
    }

    /// Is this username or phone number valid and still free in the
    /// application (all regions)? Use it while the user types in a sign-up
    /// or profile form. Email addresses can't be checked (that would reveal
    /// which addresses have accounts).
    ///
    /// ```swift
    /// let result = try await fox.checkAvailability(field: .username, value: "ece")
    /// if !result.available { /* "This username is taken" */ }
    /// ```
    ///
    /// A malformed value throws `FoxLoginError` with code `invalid_field` (400).
    public func checkAvailability(field: AvailabilityField, value: String) async throws -> Availability {
        let data = try await send("client.check", body: CheckRequest(field: field.rawValue, value: value))
        return try decoder.decode(Availability.self, from: data)
    }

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

    /// `base` with a query encoded like URLSearchParams. URLComponents
    /// leaves ":", "/", "?" and "+" alone in query values; encoding them
    /// keeps a redirect URI as one parameter.
    private nonisolated static func url(_ base: String, query: [(String, String)]) -> URL {
        var components = URLComponents(string: base)!
        components.percentEncodedQuery = query
            .map { "\($0.0)=\(formEncode($0.1))" }
            .joined(separator: "&")
        return components.url!
    }

    private nonisolated static func formEncode(_ value: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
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

    private static func invalidPhoneError() -> FoxLoginError {
        FoxLoginError(
            status: 0,
            code: "invalid_field",
            message: "phone: an international number such as +905321234567.",
            details: ["field": "phone"]
        )
    }

    private static func checkProfilePhone(_ profile: [String: JSONValue]?) throws {
        if case .string(let phone)? = profile?["phone"],
           !phone.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           normalizePhone(phone) == nil {
            throw invalidPhoneError()
        }
    }

    /// Posts to a sign-in-shaped endpoint and either stores the resulting session
    /// (`.signedIn`) or, when the account has two-factor authentication on,
    /// returns the MFA token without storing anything (`.mfaRequired`).
    private func completeSignIn<Body: Encodable>(_ op: String, body: Body, host: String? = nil) async throws -> SignInResult {
        let usedHost: String
        if let host { usedHost = host } else { usedHost = await resolvedEntryHost() }
        let data = try await send(op, body: body, host: usedHost)
        let payload = try decoder.decode(SignInResponsePayload.self, from: data)
        switch payload {
        case .mfaRequired(let mfaToken, let factors):
            mfaHosts[mfaToken] = usedHost
            return .mfaRequired(mfaToken: mfaToken, factors: factors)
        case .mfaSetupRequired(let mfaToken, let factors):
            mfaHosts[mfaToken] = usedHost
            return .mfaSetupRequired(mfaToken: mfaToken, factors: factors)
        case .session(let session):
            // The session belongs to the user's region (a Google sign-up may be created elsewhere).
            var regionHost = usedHost
            if !session.user.region.isEmpty {
                regionHost = await hostOf(session.user.region)
            }
            try await save(user: session.user, tokens: session.tokenPair, host: regionHost)
            return .signedIn(session.user)
        }
    }

    /// Confirms the verification code sent by `signUp`. Resolves to
    /// `.signedIn` (the session is stored) or, when the account has
    /// two-factor authentication on, `.mfaRequired` — finish with
    /// `verifyMfa(mfaToken:code:)`.
    @discardableResult
    public func verifySignUp(email: String, code: String) async throws -> SignInResult {
        let host = try await hostForEmail(email)
        return try await completeSignIn("client.sign_up.verify", body: VerifySignUpRequest(email: email, code: code), host: host)
    }

    /// Authenticates a user. Resolves to `.signedIn` (the session is stored)
    /// or, when the account has two-factor authentication on,
    /// `.mfaRequired` — finish with `verifyMfa(mfaToken:code:)`.
    @discardableResult
    public func signIn(email: String, password: String) async throws -> SignInResult {
        let host = try await hostForEmail(email)
        return try await completeSignIn("client.sign_in", body: SignInRequest(email: email, password: password), host: host)
    }

    /// Signs in with an email address or, where the application's
    /// `sign_in.username` is on (`AppConfig.signIn.username`), a username
    /// (sends `{identifier, password}`). An identifier without `@` is
    /// located by username when that is on, so the call goes to the user's
    /// region. A wrong or unknown username answers like a wrong password
    /// (`401 invalid_credentials`). Resolves like `signIn(email:password:)`.
    @discardableResult
    public func signIn(identifier: String, password: String) async throws -> SignInResult {
        let host = try await hostForIdentifier(identifier)
        return try await completeSignIn("client.sign_in", body: IdentifierSignInRequest(identifier: identifier, password: password), host: host)
    }

    /// Finishes a sign-in that returned `.mfaRequired`: a 6-digit TOTP code
    /// or a recovery code, or with `factor` `"sms"` the code from
    /// `sendMfaSmsCode(mfaToken:)`. Stores the new session and returns the
    /// signed-in user.
    @discardableResult
    public func verifyMfa(mfaToken: String, code: String, factor: String? = nil) async throws -> FoxUser {
        let host = mfaHosts[mfaToken] ?? entryHost
        let body = VerifyMfaRequest(mfaToken: mfaToken, code: code, factor: (factor?.isEmpty ?? true) ? nil : factor)
        let data = try await send("client.sign_in.mfa", body: body, host: host)
        let payload = try decoder.decode(SessionPayload.self, from: data)
        mfaHosts.removeValue(forKey: mfaToken)
        try await save(user: payload.user, tokens: payload.tokenPair, host: host)
        return payload.user
    }

    // MARK: - Two-factor setup

    /// Starts two-factor setup: returns the secret and an `otpauth://` URL to
    /// show as a QR code. For the signed-in user, or with `mfaToken` from
    /// `.mfaSetupRequired` during a sign-in in an application that requires
    /// 2FA. Not active until `enableTotp(code:mfaToken:)`.
    public func setupTotp(mfaToken: String? = nil) async throws -> TotpSetup {
        let data = try await mfaCall("client.mfa.totp.setup", code: nil, mfaToken: mfaToken)
        let r = try decoder.decode(TotpSetupResponse.self, from: data)
        return TotpSetup(secret: r.secret, otpauthURL: r.otpauthURL)
    }

    /// Turns 2FA on with the first code from the authenticator app. Returns
    /// the one-time recovery codes (empty when the application turned them
    /// off) — show them once. With `mfaToken` the waiting sign-in finishes
    /// too: the session is stored and `user` is the signed-in user.
    @discardableResult
    public func enableTotp(code: String, mfaToken: String? = nil) async throws -> TotpEnabled {
        let data = try await mfaCall("client.mfa.totp.enable", code: code, mfaToken: mfaToken)
        let r = try decoder.decode(TotpEnableResponse.self, from: data)
        var user: FoxUser?
        if let mfaToken, let signedIn = r.user, let accessToken = r.accessToken,
           let refreshToken = r.refreshToken, let expiresIn = r.expiresIn {
            let host = mfaHosts[mfaToken] ?? entryHost
            mfaHosts.removeValue(forKey: mfaToken)
            let tokens = TokenPair(
                sessionId: r.sessionId ?? "",
                accessToken: accessToken,
                refreshToken: refreshToken,
                tokenType: r.tokenType ?? "Bearer",
                expiresIn: expiresIn
            )
            try await save(user: signedIn, tokens: tokens, host: host)
            user = signedIn
        }
        return TotpEnabled(recoveryCodes: r.recoveryCodes ?? [], user: user)
    }

    /// Turns 2FA off for the signed-in user; needs a current code (or a
    /// recovery code). Throws `signed_out` (401) when nobody is signed in.
    public func disableTotp(code: String) async throws {
        _ = try await mfaCall("client.mfa.totp.disable", code: code, mfaToken: nil)
    }

    /// A 2FA call with the access token, or (during a sign-in) with the
    /// setup `mfaToken` in the body, sent to the host that issued it.
    private func mfaCall(_ op: String, code: String?, mfaToken: String?) async throws -> Data {
        if let mfaToken {
            return try await send(op, body: MfaCallRequest(code: code, mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost)
        }
        let token = try await requireToken()
        let body: Data
        do {
            body = try encoder.encode(MfaCallRequest(code: code, mfaToken: nil))
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
        return try await atAccountHost(op, bearer: token, body: body)
    }

    // MARK: - SMS sign-in

    /// SMS sign-in, step 1: sends a 6-digit code to the user with this phone
    /// number (international format, e.g. `"+905321234567"`). Always
    /// resolves, also when no account has the number. Needs SMS sign-in
    /// turned on for the application. A number that is not international
    /// throws `invalid_field` (`details["field"]` `"phone"`) before anything
    /// is sent.
    public func sendSmsCode(phone: String) async throws {
        guard let normalized = normalizePhone(phone) else { throw Self.invalidPhoneError() }
        let host = try await hostForPhone(normalized)
        _ = try await send("client.sign_in.sms", body: PhoneRequest(phone: normalized), host: host)
    }

    /// SMS sign-in, step 2: the code from the SMS signs the user in.
    /// Resolves to `.signedIn`, `.mfaRequired` or `.mfaSetupRequired`, like
    /// `signIn`.
    @discardableResult
    public func signInWithSms(phone: String, code: String) async throws -> SignInResult {
        let normalized = normalizePhone(phone) ?? phone
        let host = try await hostForPhone(normalized)
        return try await completeSignIn("client.sign_in.sms.verify", body: SmsVerifyRequest(phone: normalized, code: code), host: host)
    }

    /// Emails a one-time sign-in code. Always resolves, also when the
    /// address has no account.
    public func sendSignInCode(email: String) async throws {
        let host = try await hostForEmail(email)
        _ = try await send("client.sign_in.email_code", body: EmailRequest(email: email), host: host)
    }

    /// Signs in with the code emailed by `sendSignInCode` (passwordless).
    /// Resolves to `.signedIn` or `.mfaRequired`, like `signIn`.
    @discardableResult
    public func signInWithCode(email: String, code: String) async throws -> SignInResult {
        let host = try await hostForEmail(email)
        return try await completeSignIn("client.sign_in.email_code.verify", body: SignInWithCodeRequest(email: email, code: code), host: host)
    }

    /// Emails a password reset code, or — when the application's
    /// `passwordResetMethod` is `link` — a link to your reset page. Returns
    /// the status, `code_sent` or `link_sent`, also when the address has no
    /// account. `redirectURL` picks the reset page (one of the application's
    /// redirect URLs); the link carries a `prt_…` token for
    /// `checkPasswordResetLink(token:)` and
    /// `confirmPasswordResetLink(token:password:)`.
    @discardableResult
    public func startPasswordReset(email: String, redirectURL: String? = nil) async throws -> String {
        let host = try await hostForEmail(email)
        let url = (redirectURL?.isEmpty ?? true) ? nil : redirectURL
        return try await status("client.password_reset", body: PasswordResetRequest(email: email, redirectURL: url), host: host, fallback: "code_sent")
    }

    /// Sets a new password with the code emailed by `startPasswordReset`,
    /// ends all other sessions and signs in. Resolves to `.signedIn` or
    /// `.mfaRequired`, like `signIn`.
    @discardableResult
    public func confirmPasswordReset(email: String, code: String, password: String) async throws -> SignInResult {
        let host = try await hostForEmail(email)
        return try await completeSignIn(
            "client.password_reset.confirm",
            body: ConfirmPasswordResetRequest(email: email, code: code, password: password),
            host: host
        )
    }

    // MARK: - Session

    /// A valid access token, refreshed first when it expires within 60
    /// seconds; `nil` when signed out. Concurrent calls share one refresh
    /// (refresh tokens rotate, so two parallel refreshes would end the
    /// session).
    public func getToken() async throws -> String? {
        await ensureLoaded()
        guard let current = session else { return nil }
        let remainingMillis = current.expiresAtMillis - Self.nowMillis()
        if remainingMillis > 60_000 { return current.accessToken }
        return try await refresh()
    }

    /// Forces a refresh. Signs out on an invalid refresh token (returns
    /// `nil` rather than throwing in that case). Concurrent callers share
    /// the same in-flight refresh `Task`.
    @discardableResult
    public func refresh() async throws -> String? {
        if let existing = refreshTask {
            return try await existing.value
        }
        let task = Task { try await self.performRefresh() }
        refreshTask = task
        defer { refreshTask = nil }
        return try await task.value
    }

    private func performRefresh() async throws -> String? {
        await ensureLoaded()
        guard let current = session else { return nil }
        do {
            let data = try await atAccountHost("client.token.refresh", bearer: nil, body: encode(RefreshRequest(refreshToken: current.refreshToken)))
            let tokens = try decoder.decode(TokenPair.self, from: data)
            try await save(user: current.user, tokens: tokens)
            return tokens.accessToken
        } catch let error as FoxLoginError where error.status == 401 {
            await clear()
            return nil
        }
    }

    /// The signed-in user, fresh from the server, with their profile.
    /// Throws `FoxLoginError` with code `signed_out` (401) when nobody is
    /// signed in.
    public func getProfile() async throws -> FoxUser {
        let token = try await requireToken()
        let data = try await atAccountHost("client.profile.get", bearer: token, body: nil)
        let user = try decoder.decode(FoxUser.self, from: data)
        try await updateStoredUser(user)
        return user
    }

    /// The signed-in user changes their own details: `name` and the
    /// application's user fields marked "user can edit". Leave a parameter
    /// `nil` to keep it; an empty `name` (or a `.null` / `""` profile value)
    /// removes the value unless the field is required.
    ///
    /// ```swift
    /// let me = try await fox.updateProfile(name: "Ece", profile: ["username": "ece"])
    /// ```
    ///
    /// Errors (`FoxLoginError`, `details["field"]` names the field):
    /// `field_not_editable`, `missing_field`, `invalid_field` (400) and
    /// `field_taken` (409); `signed_out` (401) when nobody is signed in.
    @discardableResult
    public func updateProfile(name: String? = nil, profile: [String: JSONValue]? = nil) async throws -> FoxUser {
        let token = try await requireToken()
        let body: Data
        do {
            body = try encoder.encode(UpdateProfileRequest(name: name, profile: profile))
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
        let data = try await atAccountHost("client.profile.update", bearer: token, body: body)
        let user = try decoder.decode(FoxUser.self, from: data)
        try await updateStoredUser(user)
        return user
    }

    private func requireToken() async throws -> String {
        guard let token = try await getToken() else {
            throw FoxLoginError(status: 401, code: "signed_out", message: "Sign in first.")
        }
        return token
    }

    private func updateStoredUser(_ user: FoxUser) async throws {
        guard let current = session else { return }
        let stored = StoredSession(
            host: current.host,
            hostRegion: current.hostRegion,
            user: user,
            refreshToken: current.refreshToken,
            accessToken: current.accessToken,
            expiresAtMillis: current.expiresAtMillis,
            sessionId: current.sessionId
        )
        try await persist(stored)
    }

    /// Ends the session on the server and locally.
    public func signOut() async {
        await ensureLoaded()
        let current = session
        let host = await sessionHost()
        await clear()
        guard let current else { return }
        _ = try? await send("client.sign_out", body: SignOutRequest(refreshToken: current.refreshToken), host: host)
    }

    private func save(user: FoxUser, tokens: TokenPair, host: String? = nil) async throws {
        // A new sign-in (host given) drops a host learned from wrong_region.
        let stored = StoredSession(
            host: host ?? session?.host,
            hostRegion: host == nil ? session?.hostRegion : nil,
            user: user,
            refreshToken: tokens.refreshToken,
            accessToken: tokens.accessToken,
            expiresAtMillis: Self.nowMillis() + Int64(tokens.expiresIn) * 1000,
            sessionId: tokens.sessionId.isEmpty ? session?.sessionId : tokens.sessionId
        )
        try await persist(stored)
    }

    private func persist(_ stored: StoredSession) async throws {
        session = stored
        let data = try encoder.encode(stored)
        let string = String(decoding: data, as: UTF8.self)
        try await storage.set(storageKey, value: string)
        emit()
    }

    private func clear() async {
        let had = session != nil
        session = nil
        try? await storage.remove(storageKey)
        if had { emit() }
    }

    private static func nowMillis() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    // MARK: - Contract 0.10 helpers

    /// Posts and reads `{"status": …}`; `fallback` when the body has none.
    private func status<Body: Encodable>(_ op: String, body: Body, host: String, fallback: String) async throws -> String {
        let data = try await send(op, body: body, host: host)
        return Self.statusOf(data, fallback: fallback)
    }

    private nonisolated static func statusOf(_ data: Data, fallback: String) -> String {
        if data.isEmpty { return fallback }
        return (try? JSONDecoder().decode(StatusResponse.self, from: data))?.status ?? fallback
    }

    /// The host a `prt_<region>_…` or `fit_<region>_…` token belongs to
    /// (the entry host for other tokens).
    private func hostOfToken(_ token: String, prefix: String) async -> String {
        let head = prefix + "_"
        guard token.hasPrefix(head) else { return entryHost }
        let rest = token.dropFirst(head.count)
        guard rest.count > 3 else { return entryHost }
        let region = rest.prefix(2)
        let separator = rest.index(rest.startIndex, offsetBy: 2)
        guard rest[separator] == "_",
              region.allSatisfy({ $0.isASCII && $0.isLowercase && $0.isLetter }) else { return entryHost }
        return await hostOf(String(region))
    }

    /// The host a `409 wrong_region` answer names, or `nil` for any other error.
    private func wrongRegionHost(_ error: FoxLoginError) -> String? {
        guard error.code == "wrong_region", let other = error.details["host"]?.stringValue, !other.isEmpty else { return nil }
        let region = (error.details["region"]?.stringValue ?? "").uppercased()
        return hostOverrides[region] ?? Self.stripTrailingSlash(other)
    }

    /// A call with the publishable key and the user's access token, at the
    /// session's host. Throws `signed_out` (401) when nobody is signed in.
    private func authed(_ op: String, params: [String: String] = [:], body: Data? = nil) async throws -> Data {
        let token = try await requireToken()
        return try await atAccountHost(op, params: params, bearer: token, body: body)
    }

    private func encode<Body: Encodable>(_ body: Body) throws -> Data {
        do {
            return try encoder.encode(body)
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
    }

    private nonisolated static func pathSegment(_ value: String) -> String {
        formEncode(value)
    }

    // MARK: - Sign-up in steps

    /// Sign-up in steps (email, code, password), step 1: emails a six-digit
    /// code. No user exists yet. Returns `verification_sent`, also when the
    /// address already has an account. Sent to the region of `country`
    /// (following one `wrong_region` answer). `signUp` keeps working; use
    /// either. A malformed email throws `invalid_email` (status 0) before
    /// anything is sent.
    @discardableResult
    public func startSignUp(email: String, country: String) async throws -> String {
        guard isValidEmail(email) else {
            throw FoxLoginError(status: 0, code: "invalid_email", message: "Enter a valid email address.", details: ["field": "email"])
        }
        let body = StartSignUpRequest(email: email, country: country)
        let region = await regionForCountry(country)
        var host = await signUpHost(region)
        let result: String
        do {
            result = try await status("client.sign_up.start", body: body, host: host, fallback: "verification_sent")
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            host = other
            result = try await status("client.sign_up.start", body: body, host: host, fallback: "verification_sent")
        }
        emailHosts[email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] = host
        return result
    }

    /// Step 2: checks the code from the email without using it up. Returns
    /// `code_valid`; a wrong code throws (`invalid_code`).
    @discardableResult
    public func checkSignUpCode(email: String, code: String) async throws -> String {
        let host = try await hostForEmail(email)
        return try await status("client.sign_up.code", body: VerifySignUpRequest(email: email, code: code), host: host, fallback: "code_valid")
    }

    /// Step 3: creates the account and signs in. Resolves like `signIn`. A
    /// `profile["phone"]` that is not an international number throws
    /// `invalid_field` before anything is sent.
    @discardableResult
    public func completeSignUp(
        email: String,
        code: String,
        password: String,
        name: String? = nil,
        profile: [String: JSONValue]? = nil
    ) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        let host = try await hostForEmail(email)
        let body = CompleteSignUpRequest(email: email, code: code, password: password, name: name, profile: profile)
        return try await completeSignIn("client.sign_up.complete", body: body, host: host)
    }

    // MARK: - Password reset by link

    /// Checks the `prt_…` token from a reset link before showing the form.
    /// Returns `valid`; a used or expired link throws.
    @discardableResult
    public func checkPasswordResetLink(token: String) async throws -> String {
        let host = await hostOfToken(token, prefix: "prt")
        return try await status("client.password_reset.link.check", body: TokenRequest(token: token), host: host, fallback: "valid")
    }

    /// Sets the new password with the token from a reset link, ends the
    /// user's other sessions and signs in. Resolves like `signIn`.
    @discardableResult
    public func confirmPasswordResetLink(token: String, password: String) async throws -> SignInResult {
        let host = await hostOfToken(token, prefix: "prt")
        return try await completeSignIn("client.password_reset.link.confirm", body: TokenPasswordRequest(token: token, password: password), host: host)
    }

    // MARK: - Step-up

    /// The signed-in user proves who they are again, with their `password`
    /// or a two-factor `code` (give exactly one, otherwise `invalid_field`,
    /// status 0). Your backend asks for this with `403 step_up_required`
    /// before a sensitive action. The stored access token is replaced by a
    /// fresh one; the refresh token stays.
    @discardableResult
    public func stepUp(password: String? = nil, code: String? = nil) async throws -> StepUpResult {
        let hasPassword = !(password ?? "").isEmpty
        let hasCode = !(code ?? "").isEmpty
        guard hasPassword != hasCode else {
            throw FoxLoginError(
                status: 0,
                code: "invalid_field",
                message: "Give the password or a code, not both.",
                details: ["field": .string(hasPassword ? "code" : "password")]
            )
        }
        let body = try encode(StepUpRequest(password: hasPassword ? password : nil, code: hasCode ? code : nil))
        let data = try await authed("client.step_up", body: body)
        let r = try decoder.decode(StepUpResponse.self, from: data)
        if let current = session, let accessToken = r.accessToken, !accessToken.isEmpty {
            let sid = r.sessionId.flatMap { $0.isEmpty ? nil : $0 } ?? current.sessionId
            let stored = StoredSession(
                host: current.host,
                hostRegion: current.hostRegion,
                user: current.user,
                refreshToken: current.refreshToken,
                accessToken: accessToken,
                expiresAtMillis: Self.nowMillis() + Int64(r.expiresIn ?? 0) * 1000,
                sessionId: sid
            )
            try await persist(stored)
        }
        return StepUpResult(authTime: r.authTime ?? 0, amr: r.amr ?? [], mfa: r.mfa ?? false)
    }

    // MARK: - Invitations

    /// What an invitation token (`fox_invitation` in the emailed link)
    /// stands for. Changes nothing. Sent to the region in the `fit_…`
    /// token, following one `wrong_region` answer.
    public func lookupInvitation(token: String) async throws -> InvitationInfo {
        let host = await hostOfToken(token, prefix: "fit")
        let data: Data
        do {
            data = try await send("client.invitations.lookup", body: TokenRequest(token: token), host: host)
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            data = try await send("client.invitations.lookup", body: TokenRequest(token: token), host: other)
        }
        return try decoder.decode(InvitationInfo.self, from: data)
    }

    /// Accepts an invitation: creates the invited account and signs it in.
    /// `password` is needed when the lookup says `password.required`; `name`
    /// and `profile` carry the fields the invitation did not set. Resolves
    /// like `signIn`.
    @discardableResult
    public func acceptInvitation(
        token: String,
        password: String? = nil,
        name: String? = nil,
        profile: [String: JSONValue]? = nil
    ) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        let body = AcceptInvitationRequest(token: token, password: password, name: name, profile: profile)
        let host = await hostOfToken(token, prefix: "fit")
        do {
            return try await completeSignIn("client.invitations.accept", body: body, host: host)
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            return try await completeSignIn("client.invitations.accept", body: body, host: other)
        }
    }

    // MARK: - Sign-in links and redirects

    /// Emails a sign-in link that opens `redirectURI` (one of the
    /// application's redirect URLs) with `fox_magic` and `fox_region`; read
    /// it with `handleRedirect(_:expectedState:)`. Returns `link_sent`, also
    /// when the address has no account.
    @discardableResult
    public func sendMagicLink(email: String, redirectURI: String) async throws -> String {
        let host = try await hostForEmail(email)
        return try await status("client.sign_in.magic_link", body: MagicLinkRequest(email: email, redirectURI: redirectURI), host: host, fallback: "link_sent")
    }

    /// Signs in with the `fox_magic` token of a sign-in link, at the host of
    /// its `fox_region`. Resolves like `signIn`.
    @discardableResult
    public func signInWithMagicLink(token: String, region: String? = nil) async throws -> SignInResult {
        var host = await resolvedEntryHost()
        if let region, !region.isEmpty { host = await hostOf(region) }
        return try await completeSignIn("client.sign_in.magic_link.verify", body: TokenRequest(token: token), host: host)
    }

    /// Reads the URL a social sign-in or an emailed sign-in link returned to
    /// and finishes what it can: a `fox_code` is exchanged and a `fox_magic`
    /// link signs in (`.completed`); a new social user needs the country
    /// (`.countryRequired`) or profile fields (`.profileRequired`). A
    /// `fox_error` throws `FoxLoginError` with that code and the message
    /// "The sign-in did not finish (…)." (`retryable` is false for
    /// `access_denied` and `email_not_verified`). Returns `nil` when `url` is
    /// not a Fox Login return. `expectedState` is checked like in
    /// `parseGoogleRedirect(_:expectedState:)`.
    public func handleRedirect(_ url: URL, expectedState: String? = nil) async throws -> RedirectResult? {
        guard let redirect = try parseGoogleRedirect(url, expectedState: expectedState) else { return nil }
        switch redirect {
        case .magicLink(let token, let region):
            let result = try await signInWithMagicLink(token: token, region: region)
            return .completed(result)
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

    // MARK: - SMS two-factor

    /// During a sign-in that returned `.mfaRequired` with `sms` in its
    /// factors: texts the code. Finish with
    /// `verifyMfa(mfaToken:code:factor: "sms")`. Returns `code_sent`.
    @discardableResult
    public func sendMfaSmsCode(mfaToken: String) async throws -> String {
        try await status("client.sign_in.mfa.sms", body: MfaTokenRequest(mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost, fallback: "code_sent")
    }

    /// Starts SMS two-factor: texts a code to `phone`. For the signed-in
    /// user, or with `mfaToken` from `.mfaSetupRequired`. Not active until
    /// `enableSmsMfa(code:mfaToken:)`. A number that is not international
    /// throws `invalid_field` before anything is sent. Returns `code_sent`.
    @discardableResult
    public func setupSmsMfa(phone: String, mfaToken: String? = nil) async throws -> String {
        guard let normalized = normalizePhone(phone) else { throw Self.invalidPhoneError() }
        let data: Data
        if let mfaToken {
            data = try await send("client.mfa.sms.setup", body: SmsSetupRequest(phone: normalized, mfaToken: mfaToken), host: mfaHosts[mfaToken] ?? entryHost)
        } else {
            let body = try encode(SmsSetupRequest(phone: normalized, mfaToken: nil))
            data = try await authed("client.mfa.sms.setup", body: body)
        }
        return Self.statusOf(data, fallback: "code_sent")
    }

    /// Turns SMS two-factor on with the texted code. With `mfaToken` the
    /// waiting sign-in finishes too: the session is stored and `user` is the
    /// signed-in user.
    @discardableResult
    public func enableSmsMfa(code: String, mfaToken: String? = nil) async throws -> SmsMfaEnabled {
        let data = try await mfaCall("client.mfa.sms.enable", code: code, mfaToken: mfaToken)
        let r = try decoder.decode(SmsEnableResponse.self, from: data)
        var user: FoxUser?
        if let mfaToken, let signedIn = r.user, let accessToken = r.accessToken,
           let refreshToken = r.refreshToken, let expiresIn = r.expiresIn {
            let host = mfaHosts[mfaToken] ?? entryHost
            mfaHosts.removeValue(forKey: mfaToken)
            let tokens = TokenPair(
                sessionId: r.sessionId ?? "",
                accessToken: accessToken,
                refreshToken: refreshToken,
                tokenType: r.tokenType ?? "Bearer",
                expiresIn: expiresIn
            )
            try await save(user: signedIn, tokens: tokens, host: host)
            user = signedIn
        }
        return SmsMfaEnabled(phone: r.phone ?? "", user: user)
    }

    /// Texts a fresh code to the signed-in user's two-factor number (before
    /// `stepUp` or `removeSmsMfa`). Returns `code_sent`.
    @discardableResult
    public func sendSmsMfaCode() async throws -> String {
        let data = try await mfaCall("client.mfa.sms.send", code: nil, mfaToken: nil)
        return Self.statusOf(data, fallback: "code_sent")
    }

    /// Turns SMS two-factor off for the signed-in user; needs a current code.
    public func removeSmsMfa(code: String) async throws {
        _ = try await mfaCall("client.mfa.sms.remove", code: code, mfaToken: nil)
    }

    // MARK: - Passkeys
    //
    // Hand `PasskeyChallenge.options` to AuthenticationServices
    // (`ASAuthorizationPlatformPublicKeyCredentialProvider`) and pass its
    // answer, in WebAuthn's JSON form, as `credential`.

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
    /// and returns the signed-in user.
    @discardableResult
    public func finishPasskeyMfa(mfaToken: String, passkeyToken: String, credential: [String: JSONValue]) async throws -> FoxUser {
        let host = mfaHosts[mfaToken] ?? entryHost
        let body = FinishPasskeyRequest(mfaToken: mfaToken, passkeyToken: passkeyToken, credential: credential)
        let data = try await send("client.sign_in.mfa.passkey.verify", body: body, host: host)
        let payload = try decoder.decode(SessionPayload.self, from: data)
        mfaHosts.removeValue(forKey: mfaToken)
        try await save(user: payload.user, tokens: payload.tokenPair, host: host)
        return payload.user
    }

    // MARK: - Hosted pages

    /// A fresh PKCE pair (S256): 32 random bytes as the base64url verifier,
    /// its SHA-256 as the challenge.
    public nonisolated static func createPkce() -> Pkce {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &generator) }
        let verifier = base64URL(Data(bytes))
        let challenge = base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
        return Pkce(verifier: verifier, challenge: challenge)
    }

    private nonisolated static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// The URL of a hosted page (the sign-in pages Fox Login serves for the
    /// application): `page` is `sign-in`, `sign-up` or `reset-password`.
    /// `state` is a random value you keep and compare on return;
    /// `codeChallenge` comes from `createPkce()`. The page returns to
    /// `redirectURI` with `code`, `state` and `fox_region`: finish with
    /// `handleHostedRedirect(_:state:codeVerifier:redirectURI:)`.
    public nonisolated func hostedSignInURL(
        redirectURI: String,
        state: String,
        codeChallenge: String,
        page: String = "sign-in",
        locale: String? = nil
    ) throws -> URL {
        guard hostedPages.contains(page) else {
            throw FoxLoginError(status: 0, code: "invalid_field", message: "page must be sign-in, sign-up or reset-password.", details: ["field": "page"])
        }
        guard !state.isEmpty else {
            throw FoxLoginError(status: 0, code: "invalid_state", message: "state is required: keep it and compare it on return.")
        }
        var items = [
            ("publishable_key", publishableKey),
            ("redirect_uri", redirectURI),
            ("state", state),
            ("code_challenge", codeChallenge),
            ("code_challenge_method", "S256"),
        ]
        if let locale, !locale.isEmpty { items.append(("locale", locale)) }
        let operation = "hosted." + page.replacingOccurrences(of: "-", with: "_")
        return Self.url(entryHost + (discovery.operation(operation)?.path ?? "/hosted/\(page)"), query: items)
    }

    /// Exchanges the one-time `code` of a hosted page for the session, at
    /// `POST /v1/client/hosted/token` on the host of its `fox_region`.
    /// Compare `state` yourself first, or use `handleHostedRedirect`. A
    /// refusal is `invalid_grant` (`details["reason"]`). Resolves like
    /// `signIn`.
    @discardableResult
    public func exchangeHostedCode(code: String, codeVerifier: String, redirectURI: String, region: String? = nil) async throws -> SignInResult {
        var host = await resolvedEntryHost()
        if let region, !region.isEmpty { host = await hostOf(region) }
        let body = HostedTokenRequest(code: code, codeVerifier: codeVerifier, redirectURI: redirectURI)
        return try await completeSignIn("client.hosted.token", body: body, host: host)
    }

    /// Call with the URL a hosted page returned to. Returns `nil` when the
    /// URL carries no `code`; otherwise compares its `state` with `state` (a
    /// mismatch throws `invalid_state` and nothing is sent) and exchanges
    /// the code with `codeVerifier` at the `fox_region` host.
    public func handleHostedRedirect(_ url: URL, state: String, codeVerifier: String, redirectURI: String) async throws -> SignInResult? {
        var query: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] where query[item.name] == nil {
            query[item.name] = item.value ?? ""
        }
        guard let code = query["code"], !code.isEmpty else { return nil }
        guard !state.isEmpty, let returned = query["state"], Self.sameText(returned, state) else {
            throw FoxLoginError(status: 400, code: "invalid_state", message: "The sign-in did not start in this app. Start again.")
        }
        return try await exchangeHostedCode(code: code, codeVerifier: codeVerifier, redirectURI: redirectURI, region: query["fox_region"])
    }

    /// Compares two strings in time that does not depend on where they differ.
    private nonisolated static func sameText(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8)
        let y = Array(b.utf8)
        guard x.count == y.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<x.count {
            diff |= x[i] ^ y[i]
        }
        return diff == 0
    }

    /// The URL of the hosted sign-out page for the current session, on the
    /// host of the user's region. The browser comes back to `redirectURI`
    /// with `fox_status=signed_out` or `cancelled`; call `signOut()` there to
    /// forget the session locally. `nil` when signed out (or the session was
    /// stored by an older version without its id).
    public func hostedSignOutURL(redirectURI: String, state: String? = nil, locale: String? = nil) async -> URL? {
        await ensureLoaded()
        guard let sessionId = session?.sessionId, !sessionId.isEmpty else { return nil }
        var items = [
            ("publishable_key", publishableKey),
            ("redirect_uri", redirectURI),
            ("session_id", sessionId),
        ]
        if let state, !state.isEmpty { items.append(("state", state)) }
        if let locale, !locale.isEmpty { items.append(("locale", locale)) }
        let host = await sessionHost()
        return Self.url(host + (discovery.operation("hosted.sign_out")?.path ?? "/hosted/sign-out"), query: items)
    }

    // MARK: - HTTP

    @discardableResult
    private func send<Body: Encodable>(_ op: String, params: [String: String] = [:], body: Body, host: String? = nil) async throws -> Data {
        let encoded: Data
        do {
            encoded = try encoder.encode(body)
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
        return try await call(op, params: params, host: host, body: encoded)
    }

    private func get(_ op: String) async throws -> Data {
        try await call(op)
    }

    /// The entry host after the discovery document was read.
    private func resolvedEntryHost() async -> String {
        _ = await discovery.current()
        return entryHost
    }

    /// The operation by name, from the discovery document (read first), else
    /// the built-in table; `unknown_operation` when neither has it.
    private func operation(_ name: String) async throws -> DiscoveryOperation {
        _ = await discovery.current()
        guard let op = discovery.operation(name) else {
            throw FoxLoginError(status: 0, code: "unknown_operation", message: "Fox Login has no operation \(name).")
        }
        return op
    }

    /// Sends operation `op` (method and path from the discovery document) to
    /// `host` (the entry host by default).
    private func call(
        _ op: String,
        params: [String: String] = [:],
        query: [(String, String)] = [],
        host: String? = nil,
        bearer: String? = nil,
        body: Data? = nil
    ) async throws -> Data {
        let operation = try await operation(op)
        let path = try Discovery.fill(operation.path, params: params)
        let base = (host ?? entryHost) + path
        let url: URL?
        if query.isEmpty {
            url = URL(string: base)
        } else {
            url = URLComponents(string: base).flatMap { _ in Self.url(base, query: query) }
        }
        guard let url else {
            throw FoxLoginError(status: 0, code: "invalid_url", message: "Could not build a URL for \(op)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = operation.method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(publishableKey, forHTTPHeaderField: "X-Fox-Publishable-Key")
        if let bearer {
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        return try await perform(request)
    }

    // MARK: - Any operation (discovery)

    /// Sends any operation of the discovery document by its `operationId`
    /// (`"client.sessions.list"`, `"client.sessions.revoke"`, …), with the
    /// same headers, error type and region rules as the typed methods:
    /// signed in, it goes to the account's region with the access token
    /// (following one `409 wrong_region`); signed out, to the entry host.
    /// Operations newer than this package work without an update.
    ///
    /// `params` fill the `{name}` placeholders of the path (percent-encoded),
    /// `query` is appended to the URL, `body` is sent as JSON. Returns the
    /// decoded JSON answer, `nil` for an empty one (204).
    ///
    /// Throws `unknown_operation` for a name neither the document nor this
    /// SDK knows, `invalid_request` for a missing path parameter, and
    /// `operation_not_callable` for an operation that is not an end-user API
    /// call (`hosted` pages: use `operationURL`; `management`; `callback`).
    ///
    /// ```swift
    /// let sessions = try await fox.request("client.sessions.list")
    /// try await fox.request("client.sessions.revoke", params: ["session_id": id])
    /// ```
    @discardableResult
    public func request(
        _ operationId: String,
        params: [String: String] = [:],
        query: [String: String] = [:],
        body: JSONValue? = nil
    ) async throws -> JSONValue? {
        let op = try await operation(operationId)
        guard op.server == "region" else {
            throw FoxLoginError(
                status: 0,
                code: "operation_not_callable",
                message: op.server == "hosted"
                    ? "\(operationId) is a page the browser opens: use operationURL."
                    : "\(operationId) is not an end-user API call (\(op.server))."
            )
        }
        let encoded = try body.map { try encode($0) }
        let items = query.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
        await ensureLoaded()
        let data: Data
        if session != nil, let token = try await getToken() {
            data = try await atAccountHost(operationId, params: params, query: items, bearer: token, body: encoded)
        } else {
            data = try await call(operationId, params: params, query: items, body: encoded)
        }
        if data.isEmpty { return nil }
        do {
            return try decoder.decode(JSONValue.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the answer: \(error)")
        }
    }

    /// The full URL of an operation (for `hosted` pages and sign-in starts
    /// the browser opens): on the account's region host when signed in,
    /// else on the entry host. `params` fill the path, `query` is appended.
    public func operationURL(_ operationId: String, params: [String: String] = [:], query: [String: String] = [:]) async throws -> URL {
        let op = try await operation(operationId)
        guard op.server == "region" || op.server == "hosted" else {
            throw FoxLoginError(status: 0, code: "operation_not_callable", message: "\(operationId) is not served by a region (\(op.server)).")
        }
        let path = try Discovery.fill(op.path, params: params)
        let host = await sessionHost()
        let items = query.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
        if items.isEmpty, let url = URL(string: host + path) { return url }
        return Self.url(host + path, query: items)
    }

    /// Fetches the discovery document now (normally it is read on first use
    /// and revalidated in the background after its `max-age`). Returns the
    /// document in use afterwards; `nil` means the built-in defaults.
    @discardableResult
    public func refreshDiscovery() async -> DiscoveryDocument? {
        await discovery.refresh()
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await transport.send(request)
        } catch let error as FoxLoginError {
            throw error
        } catch {
            throw FoxLoginError(status: 0, code: "network_error", message: "Could not reach Fox Login: \(error)", retryable: true)
        }
        return try Self.handle(data: data, response: response)
    }

    private static func handle(data: Data, response: HTTPURLResponse) throws -> Data {
        if response.statusCode == 204 { return Data() }
        if (200..<300).contains(response.statusCode) { return data }

        let envelope = try? JSONDecoder().decode(ErrorEnvelope.self, from: data)
        let body = envelope?.error
        let retryAfterHeader = response.value(forHTTPHeaderField: "Retry-After")
        throw FoxLoginError(
            status: response.statusCode,
            code: body?.code ?? "http_error",
            message: body?.message ?? "HTTP \(response.statusCode)",
            retryable: (body?.retryable ?? false) || response.statusCode == 429 || response.statusCode >= 500,
            retryAfter: retryAfterHeader.flatMap { Int($0) },
            region: body?.region,
            details: body?.details ?? [:]
        )
    }
}

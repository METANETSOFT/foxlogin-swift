import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The frontend core of Fox Login (product `FoxLoginFrontend`): configuration,
/// sign-up (one call or in steps), password and email-code sign-in, password
/// reset, the second sign-in step with a code (`verifyMfa`), tokens and
/// refresh, profile, own sessions (`request`), sign-out, `locate`,
/// availability and IP checks, and the discovery document.
///
/// ```swift
/// import FoxLoginFrontend
///
/// let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_...")
/// try await fox.signUp(email: email, password: password, country: "TR")
/// switch try await fox.verifySignUp(email: email, code: code) {
/// case .signedIn(let user): print("signed in as \(user.email ?? user.username ?? user.id)")
/// case .mfaRequired(let mfaToken, _): _ = try await fox.verifyMfa(mfaToken: mfaToken, code: totpCode)
/// case .mfaSetupRequired: break // set up a factor with FoxLoginMfa
/// case .requirements(let owed): print(owed.requirements) // fill in, then completeRequirements()
/// }
/// let token = try await fox.getToken() // send to your backend as Bearer
/// ```
///
/// Everything else is a feature product with extension methods on this
/// actor, linked only when imported: `FoxLoginSocial`, `FoxLoginMagicLink`,
/// `FoxLoginPasskeys`, `FoxLoginMfa`, `FoxLoginSms`, `FoxLoginHosted`,
/// `FoxLoginInvitations`. `import FoxLogin` brings all of them, with
/// `FoxLoginClient` (this actor's earlier name) and `handleRedirect`.
///
/// Users are stored in the region of their country (Türkiye → TR, every
/// other country → EU). The client sends each call to the right region by
/// itself: sign-up to the country's region, sign-in and codes to the region
/// that has the address, session calls (refresh, sign-out, 2FA, profile) to
/// the user's region.
///
/// `FoxLoginFrontend` is an actor: every method (and the `state`/`user`
/// properties) is isolated to it, so calls from different tasks are safe
/// without extra locking. Concurrent `getToken()` callers share a single
/// in-flight refresh.
public actor FoxLoginFrontend {
    /// The resolved entry host, e.g. `https://eu.auth.foxlogin.app`.
    public nonisolated let baseURL: URL

    package nonisolated let publishableKey: String
    private let storage: SessionStorage
    private let transport: FoxLoginTransport
    private let storageKey: String
    package let decoder: JSONDecoder
    package let encoder: JSONEncoder
    /// Region (upper-cased) → host, from the `regionHosts` option.
    private nonisolated let hostOverrides: [String: String]
    /// Whether `baseURL` was passed (then it is the entry host whatever the
    /// discovery document says).
    private let explicitBaseURL: Bool
    /// The discovery document: hosts and paths (SDK contract 0.11).
    package nonisolated let discovery: Discovery

    private var session: StoredSession?
    /// The stored session's id (`ses_…`); `nil` when signed out or stored by an older version.
    package var currentSessionId: String? { session?.sessionId }
    private var loadTask: Task<Void, Never>?
    private var refreshTask: Task<String?, Error>?
    private var configTask: Task<AppConfig, Error>?
    private var continuations: [UUID: AsyncStream<AuthState>.Continuation] = [:]
    /// Email (trimmed, lower-cased) → host of its region, from sign-up or `locate`.
    private var emailHosts: [String: String] = [:]
    /// MFA token → host that issued it.
    package var mfaHosts: [String: String] = [:]
    /// A sign-in that answered `status: "requirements"`: the restricted
    /// token and the host that issued it. Not a session.
    private var pendingRequirements: (token: String, host: String)?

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
    package nonisolated var entryHost: String {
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
    package func ensureLoaded() async {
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
    package func hostOf(_ region: String) async -> String {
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
    package func hostForEmail(_ email: String) async throws -> String {
        let key = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return try await locatedHost(key: key, body: EmailRequest(email: email))
    }

    /// The region host of the user with this phone number (SMS sign-in).
    /// Asks Fox Login once per number and caches it; falls back to the entry
    /// host on servers without `locate`.
    package func hostForPhone(_ phone: String) async throws -> String {
        let key = "phone:\(normalizePhone(phone) ?? phone.trimmingCharacters(in: .whitespacesAndNewlines))"
        return try await locatedHost(key: key, body: PhoneRequest(phone: phone))
    }

    /// The region host where `identifier` (what the user typed in the
    /// sign-in box: an email, a phone number or a username) signs in. An
    /// email is located by email and an international number (`+…`) by
    /// phone; anything else is sent as `{identifier}` so the server applies
    /// the application's username and default calling code rules. Cached per
    /// value; the entry host on servers without `locate`.
    public func hostForIdentifier(_ identifier: String) async throws -> String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        switch Self.identifierKind(trimmed) {
        case .email(let email):
            return try await hostForEmail(email)
        case .phone(let phone):
            return try await hostForPhone(phone)
        default:
            let config = try? await getAppConfig()
            if config?.identifiers == nil {
                // Servers before flexible identifiers: username when it is on, else email.
                if config?.signIn.username == true {
                    return try await locatedHost(key: "username:\(trimmed.lowercased())", body: UsernameRequest(username: trimmed))
                }
                return try await hostForEmail(trimmed)
            }
            return try await locatedHost(key: "identifier:\(trimmed.lowercased())", body: IdentifierRequest(identifier: trimmed))
        }
    }

    /// The host for an explicit identifier.
    package func hostFor(_ input: FoxIdentifierInput) async throws -> String {
        switch input {
        case .email(let v): return try await hostForEmail(v)
        case .phone(let v): return try await hostForPhone(v)
        case .username(let v):
            let t = v.trimmingCharacters(in: .whitespacesAndNewlines)
            return try await locatedHost(key: "username:\(t.lowercased())", body: UsernameRequest(username: t))
        case .identifier(let v): return try await hostForIdentifier(v)
        }
    }

    /// What kind a sign-in box value is, like the server reads it without a
    /// default calling code: with `@` an email; without spaces, dashes,
    /// brackets and dots, `+` and digits a phone; anything else
    /// `.identifier` (a username, or a national number the server turns into
    /// a phone with the application's calling code).
    public nonisolated static func identifierKind(_ typed: String) -> FoxIdentifierInput {
        let t = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.contains("@") { return .email(t) }
        let compact = String(t.filter { !" -().".contains($0) })
        if compact.hasPrefix("+"), compact.count > 1, compact.dropFirst().allSatisfy({ $0.isASCII && $0.isNumber }) {
            return .phone(compact)
        }
        return .identifier(t)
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

    /// The region (and its host) of the account with this email, phone,
    /// username or sign-in box value, from `POST /v1/client/locate`. Fox
    /// Login answers without telling whether the account exists.
    public func locate(_ input: FoxIdentifierInput) async throws -> LocatedRegion {
        let data = try await send("client.locate", body: Self.identifierBody(input))
        let located: LocateResponse
        do {
            located = try decoder.decode(LocateResponse.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the region: \(error)")
        }
        let host = hostOverrides[located.region.uppercased()] ?? Self.stripTrailingSlash(located.host)
        return LocatedRegion(region: located.region, host: host)
    }

    /// `{<key>: <value>}` plus `extra`, for bodies that take an identifier.
    package nonisolated static func identifierBody(_ input: FoxIdentifierInput, _ extra: [String: JSONValue?] = [:]) -> JSONValue {
        var o: [String: JSONValue] = [input.key: .string(input.value)]
        for (k, v) in extra {
            if let v { o[k] = v }
        }
        return .object(o)
    }

    /// Host of the region the signed-in account lives in: every call after
    /// sign-in (refresh, sign-out, profile, MFA, step-up, passkeys, SMS)
    /// goes there, whichever host the sign-in went to. The entry host when
    /// signed out.
    package func sessionHost() async -> String {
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
    package func atAccountHost(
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

    /// `base` with a query encoded like URLSearchParams. URLComponents
    /// leaves ":", "/", "?" and "+" alone in query values; encoding them
    /// keeps a redirect URI as one parameter.
    package nonisolated static func url(_ base: String, query: [(String, String)]) -> URL {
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

    package static func invalidPhoneError() -> FoxLoginError {
        FoxLoginError(
            status: 0,
            code: "invalid_field",
            message: "phone: an international number such as +905321234567.",
            details: ["field": "phone"]
        )
    }

    package static func checkProfilePhone(_ profile: [String: JSONValue]?) throws {
        if case .string(let phone)? = profile?["phone"],
           !phone.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           normalizePhone(phone) == nil {
            throw invalidPhoneError()
        }
    }

    /// Posts to a sign-in-shaped endpoint and either stores the resulting session
    /// (`.signedIn`) or, when the account has two-factor authentication on,
    /// returns the MFA token without storing anything (`.mfaRequired`).
    package func completeSignIn<Body: Encodable>(_ op: String, body: Body, host: String? = nil) async throws -> SignInResult {
        let usedHost: String
        if let host { usedHost = host } else { usedHost = await resolvedEntryHost() }
        let data = try await send(op, body: body, host: usedHost)
        return try await handleSignIn(data, host: usedHost)
    }

    /// Reads a sign-in answer: stores a session (`.signedIn`), remembers an
    /// MFA token's host, or keeps a requirements token (never stored as a
    /// session).
    package func handleSignIn(_ data: Data, host usedHost: String) async throws -> SignInResult {
        let payload: SignInResponsePayload
        do {
            payload = try decoder.decode(SignInResponsePayload.self, from: data)
        } catch {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Could not read the sign-in answer: \(error)")
        }
        switch payload {
        case .mfaRequired(let mfaToken, let factors):
            mfaHosts[mfaToken] = usedHost
            return .mfaRequired(mfaToken: mfaToken, factors: factors)
        case .mfaSetupRequired(let mfaToken, let factors):
            mfaHosts[mfaToken] = usedHost
            return .mfaSetupRequired(mfaToken: mfaToken, factors: factors)
        case .requirements(let owed):
            var regionHost = usedHost
            if let region = owed.user?.region, !region.isEmpty {
                regionHost = await hostOf(region)
            }
            pendingRequirements = (owed.requirementsToken, regionHost)
            return .requirements(owed)
        case .session(let session):
            // The session belongs to the user's region (a Google sign-up may be created elsewhere).
            var regionHost = usedHost
            if !session.user.region.isEmpty {
                regionHost = await hostOf(session.user.region)
            }
            pendingRequirements = nil
            try await save(user: session.user, tokens: session.tokenPair, host: regionHost)
            return .signedIn(session.user)
        }
    }

    /// For calls that can only finish with a full session (`verifyMfa`,
    /// passkey MFA, enabling a factor with an MFA token): a
    /// `status: "requirements"` answer keeps the requirements token and
    /// throws `requirements_pending` (403; `details` has `requirements`,
    /// `details` and `requirements_token`). Returns normally for any other
    /// answer.
    package func rejectRequirements(_ data: Data, host: String) async throws {
        if let owed = noteRequirements(data, host: host) {
            throw Self.requirementsPending(owed)
        }
    }

    /// When `data` is a `status: "requirements"` answer: keeps its token
    /// (for `completeRequirements()`) and returns what is owed; else `nil`.
    package func noteRequirements(_ data: Data, host: String) -> SignInRequirements? {
        guard let payload = try? decoder.decode(SignInResponsePayload.self, from: data),
              case .requirements(let owed) = payload else { return nil }
        pendingRequirements = (owed.requirementsToken, host)
        return owed
    }

    package nonisolated static func requirementsPending(_ owed: SignInRequirements) -> FoxLoginError {
        FoxLoginError(
            status: 403,
            code: FoxLoginErrorCode.requirementsPending,
            message: "This sign-in still has requirements to meet; see completeRequirements().",
            details: [
                "requirements": .array(owed.requirements.map { JSONValue.string($0) }),
                "details": .object(owed.details),
                "requirements_token": .string(owed.requirementsToken),
            ]
        )
    }

    // MARK: - Requirements

    /// The restricted token of a sign-in that answered `.requirements`, or
    /// `nil`. The SDK sends it by itself to `getProfile`, `updateProfile`,
    /// identifier changes and `completeRequirements()`.
    public var requirementsToken: String? { pendingRequirements?.token }

    /// After the user filled in what `.requirements` asked for (profile
    /// fields with `updateProfile`, identifiers with
    /// `startIdentifierChange`…): asks the server to check again
    /// (`POST /v1/client/requirements/complete`). Resolves to `.signedIn`
    /// (the full session is stored) or `.requirements` / `.mfaSetupRequired`
    /// again. Still owing something throws `requirements_pending` (403,
    /// `details["requirements"]`). Without a pending requirements token it
    /// throws `signed_out` (401).
    @discardableResult
    public func completeRequirements() async throws -> SignInResult {
        guard let pending = pendingRequirements else {
            throw FoxLoginError(status: 401, code: "signed_out", message: "No sign-in is waiting for requirements.")
        }
        let data = try await call("client.requirements.complete", host: pending.host, bearer: pending.token, body: Data("{}".utf8))
        return try await handleSignIn(data, host: pending.host)
    }

    /// A call that accepts a full session or a requirements token: the
    /// session when signed in, else the requirements token at its host.
    /// Throws `signed_out` (401) with neither.
    package func sessionOrRequirements(
        _ op: String,
        params: [String: String] = [:],
        query: [(String, String)] = [],
        body: Data? = nil
    ) async throws -> Data {
        await ensureLoaded()
        if session != nil, let token = try await getToken() {
            return try await atAccountHost(op, params: params, query: query, bearer: token, body: body)
        }
        if let pending = pendingRequirements {
            return try await call(op, params: params, query: query, host: pending.host, bearer: pending.token, body: body)
        }
        throw FoxLoginError(status: 401, code: "signed_out", message: "Sign in first.")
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

    // MARK: - Flexible identifiers

    /// Remembers that the account of `input` lives at `host`.
    private func rememberHost(_ input: FoxIdentifierInput, _ host: String) {
        let v = input.value.trimmingCharacters(in: .whitespacesAndNewlines)
        switch input {
        case .email: emailHosts[v.lowercased()] = host
        case .phone: emailHosts["phone:\(normalizePhone(v) ?? v)"] = host
        case .username: emailHosts["username:\(v.lowercased())"] = host
        case .identifier: emailHosts["identifier:\(v.lowercased())"] = host
        }
    }

    /// Posts a sign-up-shaped call to the region of `country` (following one
    /// `409 wrong_region`); returns the answer and the host that took it.
    private func sendToCountry(_ op: String, body: JSONValue, country: String) async throws -> (Data, String) {
        let region = await regionForCountry(country)
        var host = await signUpHost(region)
        do {
            return (try await send(op, body: body, host: host), host)
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            host = other
            return (try await send(op, body: body, host: host), host)
        }
    }

    private static func missingIdentifierError() -> FoxLoginError {
        FoxLoginError(
            status: 0,
            code: FoxLoginErrorCode.missingIdentifier,
            message: "Enter an email address, a phone number or a username."
        )
    }

    /// Sign-up with any identifiers the application takes
    /// (`AppConfig.identifiers`): an email, a phone number (E.164) and/or a
    /// username, a password (optional where the application allows
    /// passwordless accounts) and the country.
    ///
    /// With an email or a phone a code is sent (to the email when both are
    /// given, else by SMS) and the result is `.verificationSent(channel:)`:
    /// finish with `verifySignUp(_:code:)`. The answer is the same when the
    /// value already has an account. With only a username the account is
    /// created at once: `.completed(SignInResult)`.
    ///
    /// Checked before anything is sent (status 0): no identifier →
    /// `missing_identifier`, a malformed email → `invalid_email`, a phone
    /// that is not international → `invalid_field` (`details["field"]`
    /// `"phone"`). End users can't pick labels at sign-up any more (the
    /// server answers `400 labels_not_allowed`); set them from your backend
    /// with the secret key.
    @discardableResult
    public func signUp(_ input: SignUpInput) async throws -> SignUpOutcome {
        func clean(_ v: String?) -> String? {
            guard let t = v?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
            return t
        }
        let email = clean(input.email)
        var phone = clean(input.phone)
        let username = clean(input.username)
        guard email != nil || phone != nil || username != nil else { throw Self.missingIdentifierError() }
        if let email, !isValidEmail(email) {
            throw FoxLoginError(status: 0, code: "invalid_email", message: "Enter a valid email address.", details: ["field": "email"])
        }
        if let raw = phone {
            guard let normalized = normalizePhone(raw) else { throw Self.invalidPhoneError() }
            phone = normalized
        }
        try Self.checkProfilePhone(input.profile)
        var o: [String: JSONValue] = ["country": .string(input.country)]
        if let email { o["email"] = .string(email) }
        if let phone { o["phone"] = .string(phone) }
        if let username { o["username"] = .string(username) }
        if let password = input.password { o["password"] = .string(password) }
        if let name = input.name { o["name"] = .string(name) }
        if let profile = input.profile { o["profile"] = .object(profile) }
        let (data, host) = try await sendToCountry("client.sign_up", body: .object(o), country: input.country)
        if let email { rememberHost(.email(email), host) }
        if let phone { rememberHost(.phone(phone), host) }
        if let username { rememberHost(.username(username), host) }
        let fallbackChannel = email != nil ? "email" : "phone"
        if data.isEmpty {
            return .verificationSent(channel: fallbackChannel)
        }
        if let answer = try? decoder.decode(ChannelStatusResponse.self, from: data), answer.status == "verification_sent" {
            return .verificationSent(channel: answer.channel ?? fallbackChannel)
        }
        return .completed(try await handleSignIn(data, host: host))
    }

    /// Confirms the code `signUp(_:)` or `startSignUp(_:country:)` sent, by
    /// the email or phone it went to (`.identifier` works too). Resolves
    /// like `signIn`.
    @discardableResult
    public func verifySignUp(_ input: FoxIdentifierInput, code: String) async throws -> SignInResult {
        let host = try await hostFor(input)
        return try await completeSignIn("client.sign_up.verify", body: Self.identifierBody(input, ["code": .string(code)]), host: host)
    }

    /// A guest account: no email, phone or username needed; the user gets a
    /// `guest-…` username and is signed in. Needs `AppConfig.identifiers.guest`
    /// (else `403 guest_disabled`).
    @discardableResult
    public func signUpAsGuest(country: String) async throws -> SignInResult {
        let (data, host) = try await sendToCountry("client.sign_up.guest", body: ["country": .string(country)], country: country)
        return try await handleSignIn(data, host: host)
    }

    /// Passwordless sign-in, step 1: sends a code to what the user typed (an
    /// email gets an email, a phone number an SMS). Returns `code_sent`, also
    /// when no account has the value.
    @discardableResult
    public func sendSignInCode(identifier: String) async throws -> String {
        let host = try await hostForIdentifier(identifier)
        return try await status("client.sign_in.code", body: IdentifierRequest(identifier: identifier), host: host, fallback: "code_sent")
    }

    /// Passwordless sign-in, step 2: the code signs the user in. Resolves
    /// like `signIn`.
    @discardableResult
    public func verifySignInCode(identifier: String, code: String) async throws -> SignInResult {
        let host = try await hostForIdentifier(identifier)
        return try await completeSignIn("client.sign_in.code.verify", body: IdentifierCodeRequest(identifier: identifier, code: code), host: host)
    }

    /// Password reset by email (a code or a link, as before) or by phone (an
    /// SMS code) or by what the user typed. Returns `code_sent` or
    /// `link_sent`, also when no account has the value.
    @discardableResult
    public func startPasswordReset(_ input: FoxIdentifierInput, redirectURL: String? = nil) async throws -> String {
        if case .email(let email) = input {
            return try await startPasswordReset(email: email, redirectURL: redirectURL)
        }
        let host = try await hostFor(input)
        let url = (redirectURL?.isEmpty ?? true) ? nil : redirectURL
        let body = Self.identifierBody(.identifier(input.value), ["redirect_url": url.map { JSONValue.string($0) }])
        return try await status("client.password_reset", body: body, host: host, fallback: "code_sent")
    }

    /// Sets a new password with the code `startPasswordReset(_:)` sent.
    /// Resolves like `signIn`.
    @discardableResult
    public func confirmPasswordReset(_ input: FoxIdentifierInput, code: String, password: String) async throws -> SignInResult {
        if case .email(let email) = input {
            return try await confirmPasswordReset(email: email, code: code, password: password)
        }
        let host = try await hostFor(input)
        let body = Self.identifierBody(.identifier(input.value), ["code": .string(code), "password": .string(password)])
        return try await completeSignIn("client.password_reset.confirm", body: body, host: host)
    }

    /// Finishes a sign-in that returned `.mfaRequired`: a 6-digit TOTP code
    /// or a recovery code, or with `factor` `"sms"` the code from
    /// `sendMfaSmsCode(mfaToken:)`. Stores the new session and returns the
    /// signed-in user. When the account still owes something after the
    /// second step (`status: "requirements"`), throws `requirements_pending`
    /// (403) and keeps the token for `completeRequirements()`.
    @discardableResult
    public func verifyMfa(mfaToken: String, code: String, factor: String? = nil) async throws -> FoxUser {
        let host = mfaHosts[mfaToken] ?? entryHost
        let body = VerifyMfaRequest(mfaToken: mfaToken, code: code, factor: (factor?.isEmpty ?? true) ? nil : factor)
        let data = try await send("client.sign_in.mfa", body: body, host: host)
        mfaHosts.removeValue(forKey: mfaToken)
        try await rejectRequirements(data, host: host)
        let payload = try decoder.decode(SessionPayload.self, from: data)
        try await save(user: payload.user, tokens: payload.tokenPair, host: host)
        return payload.user
    }

    // MARK: - Email-code sign-in and password reset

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
        let data = try await sessionOrRequirements("client.profile.get")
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
    /// `field_taken` (409); `identifier_change_2fa_required` (409) for
    /// `phone`, `username` or `email` (use `startIdentifierChange`;
    /// `details["field"]`, `details["factors"]`, `details["steps"]`); `signed_out`
    /// (401) when nobody is signed in. Works with a requirements token too.
    @discardableResult
    public func updateProfile(name: String? = nil, profile: [String: JSONValue]? = nil) async throws -> FoxUser {
        let body: Data
        do {
            body = try encoder.encode(UpdateProfileRequest(name: name, profile: profile))
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
        let data = try await sessionOrRequirements("client.profile.update", body: body)
        let user = try decoder.decode(FoxUser.self, from: data)
        try await updateStoredUser(user)
        return user
    }

    /// Replaces the stored user (after an identifier change).
    package func storeUser(_ user: FoxUser) async throws {
        try await updateStoredUser(user)
    }

    package func requireToken() async throws -> String {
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

    package func save(user: FoxUser, tokens: TokenPair, host: String? = nil) async throws {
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

    /// Replaces the stored access token (after a step-up); the refresh token
    /// and the user stay. Does nothing when signed out.
    package func replaceAccessToken(_ accessToken: String, expiresIn: Int, sessionId: String?) async throws {
        guard let current = session else { return }
        let stored = StoredSession(
            host: current.host,
            hostRegion: current.hostRegion,
            user: current.user,
            refreshToken: current.refreshToken,
            accessToken: accessToken,
            expiresAtMillis: Self.nowMillis() + Int64(expiresIn) * 1000,
            sessionId: sessionId.flatMap { $0.isEmpty ? nil : $0 } ?? current.sessionId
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
        pendingRequirements = nil
        try? await storage.remove(storageKey)
        if had { emit() }
    }

    private static func nowMillis() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    // MARK: - Contract 0.10 helpers

    /// Posts and reads `{"status": …}`; `fallback` when the body has none.
    package func status<Body: Encodable>(_ op: String, body: Body, host: String, fallback: String) async throws -> String {
        let data = try await send(op, body: body, host: host)
        return Self.statusOf(data, fallback: fallback)
    }

    package nonisolated static func statusOf(_ data: Data, fallback: String) -> String {
        if data.isEmpty { return fallback }
        return (try? JSONDecoder().decode(StatusResponse.self, from: data))?.status ?? fallback
    }

    /// The host a `prt_<region>_…` or `fit_<region>_…` token belongs to
    /// (the entry host for other tokens).
    package func hostOfToken(_ token: String, prefix: String) async -> String {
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
    package func wrongRegionHost(_ error: FoxLoginError) -> String? {
        guard error.code == "wrong_region", let other = error.details["host"]?.stringValue, !other.isEmpty else { return nil }
        let region = (error.details["region"]?.stringValue ?? "").uppercased()
        return hostOverrides[region] ?? Self.stripTrailingSlash(other)
    }

    /// A call with the publishable key and the user's access token, at the
    /// session's host. Throws `signed_out` (401) when nobody is signed in.
    package func authed(_ op: String, params: [String: String] = [:], body: Data? = nil) async throws -> Data {
        let token = try await requireToken()
        return try await atAccountHost(op, params: params, bearer: token, body: body)
    }

    package func encode<Body: Encodable>(_ body: Body) throws -> Data {
        do {
            return try encoder.encode(body)
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }
    }

    package nonisolated static func pathSegment(_ value: String) -> String {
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

    /// Sign-up in steps, step 1, with an email or a phone number (or a
    /// sign-in box value): sends a code (email or SMS). Returns
    /// `verification_sent`, also when the value already has an account.
    @discardableResult
    public func startSignUp(_ input: FoxIdentifierInput, country: String) async throws -> String {
        if case .email(let email) = input {
            return try await startSignUp(email: email, country: country)
        }
        var value = input
        if case .phone(let raw) = input {
            guard let normalized = normalizePhone(raw) else { throw Self.invalidPhoneError() }
            value = .phone(normalized)
        }
        let (data, host) = try await sendToCountry("client.sign_up.start", body: Self.identifierBody(value, ["country": .string(country)]), country: country)
        rememberHost(value, host)
        return Self.statusOf(data, fallback: "verification_sent")
    }

    /// Step 2 with an email or phone: checks the code without using it up.
    @discardableResult
    public func checkSignUpCode(_ input: FoxIdentifierInput, code: String) async throws -> String {
        let host = try await hostFor(input)
        return try await status("client.sign_up.code", body: Self.identifierBody(input, ["code": .string(code)]), host: host, fallback: "code_valid")
    }

    /// Step 3: creates the account and signs in. With `.email` / `.phone`
    /// (or `.identifier`) pass the `code`; a username-only account passes
    /// `.username(…)`, no code, and `country` (required then). `password` is
    /// optional where the application allows it. Resolves like `signIn`.
    @discardableResult
    public func completeSignUp(
        _ input: FoxIdentifierInput,
        code: String? = nil,
        password: String? = nil,
        username: String? = nil,
        name: String? = nil,
        profile: [String: JSONValue]? = nil,
        country: String? = nil
    ) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        let body = Self.identifierBody(input, [
            "code": code.map { JSONValue.string($0) },
            "password": password.map { JSONValue.string($0) },
            "username": username.map { JSONValue.string($0) },
            "name": name.map { JSONValue.string($0) },
            "profile": profile.map { JSONValue.object($0) },
            "country": country.map { JSONValue.string($0) },
        ])
        if case .username = input, let country {
            let (data, host) = try await sendToCountry("client.sign_up.complete", body: body, country: country)
            return try await handleSignIn(data, host: host)
        }
        let host = try await hostFor(input)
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

    // MARK: - HTTP

    @discardableResult
    package func send<Body: Encodable>(_ op: String, params: [String: String] = [:], body: Body, host: String? = nil) async throws -> Data {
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
    package func resolvedEntryHost() async -> String {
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
    package func call(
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

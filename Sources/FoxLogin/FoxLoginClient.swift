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
/// try await fox.verifySignUp(email: email, code: code)
/// let token = try await fox.getToken() // send to your backend as Bearer
/// ```
///
/// `FoxLoginClient` is an actor: every method (and the `state`/`user`
/// properties) is isolated to it, so calls from different tasks are safe
/// without extra locking. Concurrent `getToken()` callers share a single
/// in-flight refresh.
public actor FoxLoginClient {
    /// The resolved host, e.g. `https://eu.auth.foxlogin.app`.
    public nonisolated let baseURL: URL

    private let publishableKey: String
    private let storage: SessionStorage
    private let transport: FoxLoginTransport
    private let storageKey: String
    private let decoder: JSONDecoder
    private let encoder: JSONEncoder

    private var session: StoredSession?
    private var loadTask: Task<Void, Never>?
    private var refreshTask: Task<String?, Error>?
    private var continuations: [UUID: AsyncStream<AuthState>.Continuation] = [:]

    /// Creates a client for the application behind `publishableKey`.
    ///
    /// The region — and therefore `baseURL` — is read from the key unless
    /// `baseURL` overrides it (tests, self-hosting). `storage` defaults to
    /// an in-memory `MemorySessionStorage`. `transport` is injectable for
    /// tests (see `FoxLoginTransport`).
    public init(
        publishableKey: String,
        baseURL: URL? = nil,
        storage: SessionStorage = MemorySessionStorage(),
        transport: FoxLoginTransport = URLSessionTransport()
    ) throws {
        self.publishableKey = publishableKey
        if let baseURL {
            self.baseURL = Self.stripTrailingSlash(baseURL)
        } else {
            let region = try regionFromPublishableKey(publishableKey)
            guard let url = URL(string: "https://\(region).auth.foxlogin.app") else {
                throw FoxLoginError(status: 0, code: "invalid_publishable_key", message: "Could not build a host from region \(region)")
            }
            self.baseURL = url
        }
        self.storage = storage
        self.transport = transport
        let prefixLength = min(24, publishableKey.count)
        self.storageKey = "foxlogin:\(publishableKey.prefix(prefixLength))"

        self.decoder = JSONDecoder()
        self.encoder = JSONEncoder()
        self.loadTask = nil
    }

    private static func stripTrailingSlash(_ url: URL) -> URL {
        var string = url.absoluteString
        while string.hasSuffix("/") {
            string.removeLast()
        }
        return URL(string: string) ?? url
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

    /// An `AsyncStream` of `AuthState`, fired on sign-in, refresh and
    /// sign-out. Each call returns a new, independent stream.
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

    /// Always resolves, also when the address already has an account. Check
    /// email for a verification code next.
    public func signUp(email: String, password: String, country: String, name: String? = nil) async throws {
        _ = try await send("/v1/client/sign_up", body: SignUpRequest(email: email, password: password, country: country, name: name))
    }

    @discardableResult
    public func verifySignUp(email: String, code: String) async throws -> FoxUser {
        let data = try await send("/v1/client/sign_up/verify", body: VerifySignUpRequest(email: email, code: code))
        let payload = try decoder.decode(SessionPayload.self, from: data)
        try await save(user: payload.user, tokens: payload.tokenPair)
        return payload.user
    }

    @discardableResult
    public func signIn(email: String, password: String) async throws -> FoxUser {
        let data = try await send("/v1/client/sign_in", body: SignInRequest(email: email, password: password))
        let payload = try decoder.decode(SessionPayload.self, from: data)
        try await save(user: payload.user, tokens: payload.tokenPair)
        return payload.user
    }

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
            let data = try await send("/v1/client/token", body: RefreshRequest(refreshToken: current.refreshToken))
            let tokens = try decoder.decode(TokenPair.self, from: data)
            try await save(user: current.user, tokens: tokens)
            return tokens.accessToken
        } catch let error as FoxLoginError where error.status == 401 {
            await clear()
            return nil
        }
    }

    /// Ends the session on the server and locally.
    public func signOut() async {
        await ensureLoaded()
        let current = session
        await clear()
        guard let current else { return }
        _ = try? await send("/v1/client/sign_out", body: SignOutRequest(refreshToken: current.refreshToken))
    }

    private func save(user: FoxUser, tokens: TokenPair) async throws {
        let stored = StoredSession(
            user: user,
            refreshToken: tokens.refreshToken,
            accessToken: tokens.accessToken,
            expiresAtMillis: Self.nowMillis() + Int64(tokens.expiresIn) * 1000
        )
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

    // MARK: - HTTP

    private struct Empty: Decodable {}

    @discardableResult
    private func send<Body: Encodable>(_ path: String, body: Body) async throws -> Data {
        guard let url = URL(string: baseURL.absoluteString + path) else {
            throw FoxLoginError(status: 0, code: "invalid_url", message: "Could not build a URL for \(path)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(publishableKey, forHTTPHeaderField: "X-Fox-Publishable-Key")
        do {
            request.httpBody = try encoder.encode(body)
        } catch {
            throw FoxLoginError(status: 0, code: "encode_error", message: "Could not encode request body: \(error)")
        }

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

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Hosts and paths come from the deployment's discovery document,
// `GET /.well-known/foxlogin-configuration` (SDK contract 0.11): which
// regions exist, where the Management API is, and the method, path and kind
// of server of every operation. A client that is never updated still reaches
// regions and paths added after it was released.

/// The environment variable naming the deployment root (e.g. staging), where the discovery
/// document is served: `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`.
public let foxLoginBaseURLEnvironmentVariable = "FOXLOGIN_BASE_URL"

/// `FOXLOGIN_BASE_URL` from `environment` (default: the process environment, read through
/// `ProcessInfo` on every platform that has one), trimmed and without trailing slashes; `nil`
/// when unset, empty or not a URL. It names the deployment's root, where
/// `/.well-known/foxlogin-configuration` is served. Explicit `baseURL` / `discoveryURL` options
/// win over it.
public func foxLoginBaseURLFromEnvironment(
    _ environment: [String: String] = ProcessInfo.processInfo.environment
) -> URL? {
    guard var value = environment[foxLoginBaseURLEnvironmentVariable]?
        .trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
    while value.hasSuffix("/") { value.removeLast() }
    guard !value.isEmpty, let url = URL(string: value), url.scheme != nil, url.host != nil else { return nil }
    return url
}

/// One operation of the discovery document: what is needed to send it.
public struct DiscoveryOperation: Sendable, Equatable {
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
    public let method: String
    /// Full path with `{name}` placeholders, e.g. `/v1/client/passkeys/{passkey_id}`.
    public let path: String
    /// Kind of server: `region`, `hosted`, `management` or `callback`.
    public let server: String
    /// Other kinds of server that answer the same path.
    public let also: [String]

    public init(method: String, path: String, server: String, also: [String] = []) {
        self.method = method
        self.path = path
        self.server = server
        self.also = also
    }
}

/// One region of the discovery document.
public struct DiscoveryRegion: Sendable, Equatable {
    public let host: String
    public let jwksURI: String?
    /// Only `active` exists today; a region with another status gets no new sign-ups.
    public let status: String
}

/// A validated discovery document.
public struct DiscoveryDocument: Sendable, Equatable {
    public let version: Int
    public let issuer: String
    public let managementAPI: String
    public let callback: String?
    public let defaultRegion: String?
    /// Region code (upper case) → region.
    public let regions: [String: DiscoveryRegion]
    public let jwksURIs: [String]
    /// `operationId` → operation.
    public let operations: [String: DiscoveryOperation]

    /// The only format version this SDK reads.
    static let knownVersion = 1

    /// Parses and validates a document; `nil` when it is not a document of a
    /// version this SDK knows. Unknown fields are ignored.
    public static func parse(_ data: Data) -> DiscoveryDocument? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return parse(object)
    }

    static func parse(_ object: [String: Any]) -> DiscoveryDocument? {
        // A version this SDK knows; another number means a change it would misread.
        guard let version = object["version"] as? Int, version == knownVersion else { return nil }
        guard let management = object["management_api"] as? String, !management.isEmpty else { return nil }
        guard let rawRegions = object["regions"] as? [String: Any] else { return nil }
        guard let rawOperations = object["operations"] as? [String: Any] else { return nil }

        var regions: [String: DiscoveryRegion] = [:]
        for (code, value) in rawRegions {
            guard let entry = value as? [String: Any], let host = entry["host"] as? String, !host.isEmpty else { return nil }
            let jwks = entry["jwks_uri"] as? String
            let status = (entry["status"] as? String) ?? "active"
            regions[code.uppercased()] = DiscoveryRegion(host: trimSlash(host), jwksURI: jwks.map(trimSlash), status: status)
        }

        var operations: [String: DiscoveryOperation] = [:]
        let methods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE"]
        for (name, value) in rawOperations {
            guard let entry = value as? [String: Any],
                  let method = (entry["method"] as? String)?.uppercased(), methods.contains(method),
                  let path = entry["path"] as? String, path.hasPrefix("/"),
                  let server = entry["server"] as? String else { return nil }
            let also = (entry["also"] as? [Any])?.compactMap { $0 as? String } ?? []
            operations[name] = DiscoveryOperation(method: method, path: path, server: server, also: also)
        }

        let jwksURIs: [String]
        if let list = object["jwks_uris"] as? [Any] {
            jwksURIs = list.compactMap { $0 as? String }.map(trimSlash)
        } else {
            jwksURIs = regions.keys.sorted().compactMap { regions[$0]?.jwksURI }
        }
        return DiscoveryDocument(
            version: knownVersion,
            issuer: (object["issuer"] as? String) ?? Discovery.builtInIssuer,
            managementAPI: trimSlash(management),
            callback: (object["callback"] as? String).map(trimSlash),
            defaultRegion: (object["default_region"] as? String)?.uppercased(),
            regions: regions,
            jwksURIs: jwksURIs,
            operations: operations
        )
    }

    /// Whether every host the document names passes the host check: `https` on `foxlogin.app`
    /// or a name under it, an entry of `allowedHosts`, or the host of a URL in `trusting`
    /// (the URLs the developer or `FOXLOGIN_BASE_URL` gave).
    public func namesOnlyTrustedHosts(trusting: [String], allowedHosts: [String] = []) -> Bool {
        HostPolicy(allowed: allowedHosts, explicit: trusting).allows(self)
    }

    /// Every host the SDK may send something to: the Management API, the
    /// region hosts and the key sets. `callback` is not called by SDKs.
    var hostsToCheck: [String] {
        var all = [managementAPI]
        for region in regions.values {
            all.append(region.host)
            if let jwks = region.jwksURI { all.append(jwks) }
        }
        all.append(contentsOf: jwksURIs)
        return all
    }

    private static func trimSlash(_ value: String) -> String {
        var s = value.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }
}

/// Which hosts a discovery document may name: `https` on `foxlogin.app`
/// and the names under it, plus what the developer allowed explicitly.
struct HostPolicy: Sendable {
    struct Entry: Sendable, Equatable {
        let scheme: String
        let host: String
    }

    let entries: [Entry]

    /// `allowed` are entries like `auth.example.com` (https) or
    /// `http://localhost`; `explicit` are URLs the developer passed
    /// (base URL, discovery URL, region hosts), whose origins are trusted too.
    init(allowed: [String], explicit: [String]) {
        var list: [Entry] = []
        for raw in allowed + explicit {
            if let entry = Self.entry(raw) { list.append(entry) }
        }
        entries = list
    }

    private static func entry(_ raw: String) -> Entry? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard let components = URLComponents(string: withScheme),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(), !host.isEmpty else { return nil }
        return Entry(scheme: scheme, host: host)
    }

    func allows(_ url: String) -> Bool {
        guard let components = URLComponents(string: url),
              components.user == nil, components.password == nil,
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(), !host.isEmpty else { return false }
        if scheme == "https" && (host == "foxlogin.app" || host.hasSuffix(".foxlogin.app")) { return true }
        if scheme == "http" && host != "localhost" && host != "127.0.0.1" { return false }
        guard scheme == "https" || scheme == "http" else { return false }
        return entries.contains { entry in
            entry.scheme == scheme && (host == entry.host || host.hasSuffix("." + entry.host))
        }
    }

    func allows(_ document: DiscoveryDocument) -> Bool {
        document.hostsToCheck.allSatisfy(allows)
    }
}

/// A value read without awaiting (for the synchronous URL builders).
final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value

    init(_ value: Value) {
        stored = value
    }

    var value: Value {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}

/// Fetches, checks, caches and revalidates the discovery document of one
/// client. Never throws: a failure only decides which copy is used (the last
/// good one, then the built-in defaults).
package actor Discovery {
    static let path = "/.well-known/foxlogin-configuration"
    static let builtInIssuer = "https://api.foxlogin.app"
    static let builtInManagementAPI = "https://api.foxlogin.app"
    /// `max-age` when the answer has no `Cache-Control`.
    static let defaultMaxAge: TimeInterval = 300
    /// No new attempt for this long after a failed fetch.
    static let failureCooldown: TimeInterval = 30
    static let fetchTimeout: TimeInterval = 5

    /// The operations this SDK wraps, as the document lists them today. Used
    /// for an operation missing from the document, and without a document.
    static let builtInOperations: [String: DiscoveryOperation] = [
        "client.app": DiscoveryOperation(method: "GET", path: "/v1/client/app", server: "region", also: []),
        "client.check": DiscoveryOperation(method: "POST", path: "/v1/client/check", server: "region", also: []),
        "client.hosted.token": DiscoveryOperation(method: "POST", path: "/v1/client/hosted/token", server: "region", also: []),
        "client.identifiers.changes.cancel": DiscoveryOperation(method: "DELETE", path: "/v1/client/identifiers/changes/{change_id}", server: "region", also: []),
        "client.identifiers.changes.confirm": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes/{change_id}/confirm", server: "region", also: []),
        "client.identifiers.changes.create": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes", server: "region", also: []),
        "client.identifiers.changes.factor": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes/{change_id}/factor", server: "region", also: []),
        "client.identifiers.changes.old_code": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes/{change_id}/old_code", server: "region", also: []),
        "client.identifiers.changes.passkey_options": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes/{change_id}/passkey/options", server: "region", also: []),
        "client.identifiers.changes.resend": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/changes/{change_id}/resend", server: "region", also: []),
        "client.identifiers.dispute": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/dispute", server: "region", also: []),
        "client.identifiers.disputes.restore": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/disputes/{dispute_id}/restore", server: "region", also: []),
        "client.identifiers.list": DiscoveryOperation(method: "GET", path: "/v1/client/identifiers", server: "region", also: []),
        "client.identifiers.primary": DiscoveryOperation(method: "POST", path: "/v1/client/identifiers/{identifier_id}/primary", server: "region", also: []),
        "client.invitations.accept": DiscoveryOperation(method: "POST", path: "/v1/client/invitations/accept", server: "region", also: []),
        "client.invitations.lookup": DiscoveryOperation(method: "POST", path: "/v1/client/invitations/lookup", server: "region", also: []),
        "client.ip": DiscoveryOperation(method: "GET", path: "/v1/client/ip", server: "region", also: []),
        "client.locate": DiscoveryOperation(method: "POST", path: "/v1/client/locate", server: "region", also: []),
        "client.mfa.sms.enable": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/sms/enable", server: "region", also: []),
        "client.mfa.sms.remove": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/sms/remove", server: "region", also: []),
        "client.mfa.sms.send": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/sms/send", server: "region", also: []),
        "client.mfa.sms.setup": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/sms/setup", server: "region", also: []),
        "client.mfa.totp.disable": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/totp/disable", server: "region", also: []),
        "client.mfa.totp.enable": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/totp/enable", server: "region", also: []),
        "client.mfa.totp.setup": DiscoveryOperation(method: "POST", path: "/v1/client/mfa/totp/setup", server: "region", also: []),
        "client.oauth.complete": DiscoveryOperation(method: "POST", path: "/v1/client/oauth/complete", server: "region", also: []),
        "client.oauth.email_code": DiscoveryOperation(method: "POST", path: "/v1/client/oauth/email_code", server: "region", also: []),
        "client.oauth.email_code.start": DiscoveryOperation(method: "POST", path: "/v1/client/oauth/email_code/start", server: "region", also: []),
        "client.oauth.native": DiscoveryOperation(method: "POST", path: "/v1/client/oauth/native", server: "region", also: []),
        "client.oauth.token": DiscoveryOperation(method: "POST", path: "/v1/client/oauth/token", server: "region", also: []),
        "client.passkeys.delete": DiscoveryOperation(method: "DELETE", path: "/v1/client/passkeys/{passkey_id}", server: "region", also: []),
        "client.passkeys.list": DiscoveryOperation(method: "GET", path: "/v1/client/passkeys", server: "region", also: []),
        "client.passkeys.register.finish": DiscoveryOperation(method: "POST", path: "/v1/client/passkeys/register/finish", server: "region", also: []),
        "client.passkeys.register.start": DiscoveryOperation(method: "POST", path: "/v1/client/passkeys/register/start", server: "region", also: []),
        "client.passkeys.update": DiscoveryOperation(method: "PATCH", path: "/v1/client/passkeys/{passkey_id}", server: "region", also: []),
        "client.password.change": DiscoveryOperation(method: "POST", path: "/v1/client/password", server: "region", also: []),
        "client.password_reset": DiscoveryOperation(method: "POST", path: "/v1/client/password_reset", server: "region", also: []),
        "client.password_reset.confirm": DiscoveryOperation(method: "POST", path: "/v1/client/password_reset/confirm", server: "region", also: []),
        "client.password_reset.link.check": DiscoveryOperation(method: "POST", path: "/v1/client/password_reset/link/check", server: "region", also: []),
        "client.password_reset.link.confirm": DiscoveryOperation(method: "POST", path: "/v1/client/password_reset/link/confirm", server: "region", also: []),
        "client.requirements.complete": DiscoveryOperation(method: "POST", path: "/v1/client/requirements/complete", server: "region", also: []),
        "client.profile.get": DiscoveryOperation(method: "GET", path: "/v1/client/profile", server: "region", also: []),
        "client.profile.update": DiscoveryOperation(method: "PATCH", path: "/v1/client/profile", server: "region", also: []),
        "client.sign_in": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in", server: "region", also: []),
        "client.sign_in.code": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/code", server: "region", also: []),
        "client.sign_in.code.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/code/verify", server: "region", also: []),
        "client.sign_in.email_code": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/email_code", server: "region", also: []),
        "client.sign_in.email_code.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/email_code/verify", server: "region", also: []),
        "client.sign_in.magic_link": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/magic_link", server: "region", also: []),
        "client.sign_in.magic_link.code": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/magic_link/code", server: "region", also: []),
        "client.sign_in.magic_link.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/magic_link/verify", server: "region", also: []),
        "client.sign_in.mfa": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/mfa", server: "region", also: []),
        "client.sign_in.mfa.passkey": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/mfa/passkey", server: "region", also: []),
        "client.sign_in.mfa.passkey.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/mfa/passkey/verify", server: "region", also: []),
        "client.sign_in.mfa.sms": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/mfa/sms", server: "region", also: []),
        "client.sign_in.passkey": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/passkey", server: "region", also: []),
        "client.sign_in.passkey.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/passkey/verify", server: "region", also: []),
        "client.sign_in.sms": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/sms", server: "region", also: []),
        "client.sign_in.sms.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_in/sms/verify", server: "region", also: []),
        "client.sign_out": DiscoveryOperation(method: "POST", path: "/v1/client/sign_out", server: "region", also: []),
        "client.sign_up": DiscoveryOperation(method: "POST", path: "/v1/client/sign_up", server: "region", also: []),
        "client.sign_up.code": DiscoveryOperation(method: "POST", path: "/v1/client/sign_up/code", server: "region", also: []),
        "client.sign_up.complete": DiscoveryOperation(method: "POST", path: "/v1/client/sign_up/complete", server: "region", also: []),
        "client.sign_up.start": DiscoveryOperation(method: "POST", path: "/v1/client/sign_up/start", server: "region", also: []),
        "client.sign_up.verify": DiscoveryOperation(method: "POST", path: "/v1/client/sign_up/verify", server: "region", also: []),
        "client.social_accounts.delete": DiscoveryOperation(method: "DELETE", path: "/v1/client/social_accounts/{provider}", server: "region", also: []),
        "client.social_accounts.finish": DiscoveryOperation(method: "POST", path: "/v1/client/social_accounts/finish", server: "region", also: []),
        "client.social_accounts.list": DiscoveryOperation(method: "GET", path: "/v1/client/social_accounts", server: "region", also: []),
        "client.social_accounts.native": DiscoveryOperation(method: "POST", path: "/v1/client/social_accounts/native", server: "region", also: []),
        "client.social_accounts.start": DiscoveryOperation(method: "POST", path: "/v1/client/social_accounts/{provider}/start", server: "region", also: []),
        "client.step_up": DiscoveryOperation(method: "POST", path: "/v1/client/step_up", server: "region", also: []),
        "client.step_up.passkey": DiscoveryOperation(method: "POST", path: "/v1/client/step_up/passkey", server: "region", also: []),
        "client.step_up.passkey.verify": DiscoveryOperation(method: "POST", path: "/v1/client/step_up/passkey/verify", server: "region", also: []),
        "client.token.refresh": DiscoveryOperation(method: "POST", path: "/v1/client/token", server: "region", also: []),
        "discovery.get": DiscoveryOperation(method: "GET", path: "/.well-known/foxlogin-configuration", server: "management", also: ["region"]),
        "hosted.reset_password": DiscoveryOperation(method: "GET", path: "/hosted/reset-password", server: "hosted", also: []),
        "hosted.sign_in": DiscoveryOperation(method: "GET", path: "/hosted/sign-in", server: "hosted", also: []),
        "hosted.sign_out": DiscoveryOperation(method: "GET", path: "/hosted/sign-out", server: "hosted", also: []),
        "hosted.sign_up": DiscoveryOperation(method: "GET", path: "/hosted/sign-up", server: "hosted", also: []),
        "keys.jwks": DiscoveryOperation(method: "GET", path: "/.well-known/jwks.json", server: "management", also: ["region"]),
        "oauth.google.start": DiscoveryOperation(method: "GET", path: "/v1/oauth/google/start", server: "hosted", also: []),
        "oauth.start": DiscoveryOperation(method: "GET", path: "/v1/oauth/{provider}/start", server: "hosted", also: []),
    ]

    let documentURL: URL
    private let transport: FoxLoginTransport
    private let storage: SessionStorage?
    private let storageKey: String
    let policy: HostPolicy

    /// The document in use (`nil`: built-in defaults), readable without awaiting.
    nonisolated let snapshot = LockedBox<DiscoveryDocument?>(nil)
    private var rawDocument: [String: Any]?
    private var etag: String?
    private var fetchedAt: Date?
    private var maxAge: TimeInterval = defaultMaxAge
    private var lastFailureAt: Date?
    private var inFlight: Task<Void, Never>?
    private var loadedStored = false
    /// The clock; tests replace it.
    private var now: @Sendable () -> Date = { Date() }

    init(documentURL: URL, transport: FoxLoginTransport, storage: SessionStorage?, policy: HostPolicy) {
        self.documentURL = documentURL
        self.transport = transport
        self.storage = storage
        self.storageKey = "foxlogin:discovery:\(documentURL.absoluteString)"
        self.policy = policy
    }

    /// The document URL for a base URL: `base` when it already names the
    /// document, else `base` + `/.well-known/foxlogin-configuration`.
    static func documentURL(for base: URL) -> URL {
        var string = base.absoluteString
        if string.contains("/.well-known/") { return base }
        while string.hasSuffix("/") { string.removeLast() }
        return URL(string: string + path) ?? base
    }

    func setClock(_ clock: @escaping @Sendable () -> Date) {
        now = clock
    }

    /// The document to use now: a fresh copy as is; a stale copy as is while
    /// it is revalidated in the background; without a copy, the result of one
    /// fetch (shared by concurrent callers). `nil` means the built-ins.
    func current() async -> DiscoveryDocument? {
        await loadStoredOnce()
        if let doc = snapshot.value, let fetchedAt {
            if now().timeIntervalSince(fetchedAt) < maxAge { return doc }
            if inFlight == nil && !inCooldown { startFetch() }
            return doc
        }
        if let inFlight {
            await inFlight.value
            return snapshot.value
        }
        if inCooldown { return nil }
        startFetch()
        await inFlight?.value
        return snapshot.value
    }

    /// Fetches now (joins a fetch already running) and returns the document
    /// in use afterwards.
    @discardableResult
    func refresh() async -> DiscoveryDocument? {
        await loadStoredOnce()
        if inFlight == nil { startFetch() }
        await inFlight?.value
        return snapshot.value
    }

    /// Waits for a background revalidation, if one runs.
    func waitForRefresh() async {
        await inFlight?.value
    }

    private var inCooldown: Bool {
        guard let lastFailureAt else { return false }
        return now().timeIntervalSince(lastFailureAt) < Self.failureCooldown
    }

    private func startFetch() {
        inFlight = Task { await self.fetch() }
    }

    private func fetch() async {
        defer { inFlight = nil }
        var request = URLRequest(url: documentURL)
        request.httpMethod = "GET"
        request.timeoutInterval = Self.fetchTimeout
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if snapshot.value != nil, let etag {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await transport.send(request)
        } catch {
            return failed()
        }
        switch response.statusCode {
        case 200:
            guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let doc = DiscoveryDocument.parse(object), policy.allows(doc) else { return failed() }
            rawDocument = object
            snapshot.value = doc
            etag = response.value(forHTTPHeaderField: "ETag")
            fetchedAt = now()
            maxAge = Self.maxAge(response.value(forHTTPHeaderField: "Cache-Control")) ?? Self.defaultMaxAge
            lastFailureAt = nil
            await persist()
        case 304 where snapshot.value != nil:
            fetchedAt = now()
            if let age = Self.maxAge(response.value(forHTTPHeaderField: "Cache-Control")) { maxAge = age }
            if let newTag = response.value(forHTTPHeaderField: "ETag"), !newTag.isEmpty { etag = newTag }
            lastFailureAt = nil
            await persist()
        default:
            failed()
        }
    }

    private func failed() {
        lastFailureAt = now()
    }

    /// Seconds from `Cache-Control`: `max-age=N`; `no-store` / `no-cache` → 0;
    /// `nil` when the header says neither.
    static func maxAge(_ header: String?) -> TimeInterval? {
        guard let header else { return nil }
        var result: TimeInterval?
        for part in header.lowercased().split(separator: ",") {
            let directive = part.trimmingCharacters(in: .whitespaces)
            if directive == "no-store" || directive == "no-cache" { return 0 }
            if directive.hasPrefix("max-age="), let n = Double(directive.dropFirst("max-age=".count)) {
                result = max(0, n)
            }
        }
        return result
    }

    private func persist() async {
        guard let storage, let rawDocument, let fetchedAt else { return }
        var record: [String: Any] = [
            "fetched_at_ms": Int64(fetchedAt.timeIntervalSince1970 * 1000),
            "max_age": maxAge,
            "document": rawDocument,
        ]
        if let etag { record["etag"] = etag }
        guard let data = try? JSONSerialization.data(withJSONObject: record) else { return }
        try? await storage.set(storageKey, value: String(decoding: data, as: UTF8.self))
    }

    private func loadStoredOnce() async {
        guard !loadedStored else { return }
        loadedStored = true
        guard snapshot.value == nil, let storage,
              let raw = try? await storage.get(storageKey),
              let record = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any],
              let object = record["document"] as? [String: Any],
              let doc = DiscoveryDocument.parse(object), policy.allows(doc) else { return }
        rawDocument = object
        snapshot.value = doc
        etag = record["etag"] as? String
        let ms = (record["fetched_at_ms"] as? NSNumber)?.doubleValue ?? 0
        fetchedAt = Date(timeIntervalSince1970: ms / 1000)
        maxAge = (record["max_age"] as? NSNumber)?.doubleValue ?? Self.defaultMaxAge
    }

    /// The operation by name: the document's, else the built-in one.
    package nonisolated func operation(_ name: String) -> DiscoveryOperation? {
        snapshot.value?.operations[name] ?? Self.builtInOperations[name]
    }

    /// `path` with each `{name}` replaced by the percent-encoded value.
    package static func fill(_ path: String, params: [String: String]) throws -> String {
        var result = ""
        var rest = Substring(path)
        while let open = rest.firstIndex(of: "{") {
            result += rest[..<open]
            guard let close = rest[open...].firstIndex(of: "}") else {
                result += rest[open...]
                return result
            }
            let name = String(rest[rest.index(after: open)..<close])
            guard let value = params[name] else {
                throw FoxLoginError(status: 0, code: "invalid_request", message: "Missing path parameter \(name).", details: ["field": .string(name)])
            }
            result += encodeSegment(value)
            rest = rest[rest.index(after: close)...]
        }
        result += rest
        return result
    }

    static func encodeSegment(_ value: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }
}

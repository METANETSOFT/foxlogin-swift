import Foundation
import XCTest
@testable import FoxLogin
@testable import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Hosts and paths from the discovery document (SDK contract 0.11). A fake
// network answers the document and the end-user API on any host; each test
// says what the document holds and checks where the client sent its calls.

private let documentPath = "/.well-known/foxlogin-configuration"

private func base64URL(_ json: String) -> String {
    Data(json.utf8).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func accessToken(region: String) -> String {
    base64URL(#"{"alg":"EdDSA","kid":"k"}"#) + "." + base64URL(#"{"sub":"usr_x","rgn":"\#(region)"}"#) + ".sig"
}

private func userJSON(region: String) -> String {
    let r = region.lowercased()
    return #"{"id":"usr_\#(r)_1","region":"\#(region)","email":"a@example.com","email_verified":true,"name":"A","country":"US","status":"active","labels":{},"created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}"#
}

/// Storage holding a signed-in session of an account in `region`.
private func signedIn(region: String, storage: MemorySessionStorage = MemorySessionStorage()) async throws -> MemorySessionStorage {
    let expires = Int64(Date().timeIntervalSince1970 * 1000) + 600_000
    try await storage.set(
        "foxlogin:pk_live_eu_x",
        value: #"{"user":\#(userJSON(region: region)),"refresh_token":"rt0","access_token":"\#(accessToken(region: region))","expires_at":\#(expires),"session_id":"ses_1"}"#
    )
    return storage
}

/// A discovery document: EU and TR at their public hosts plus `extraRegions`,
/// the given operations (the rest come from the SDK's built-in table).
private func document(
    extraRegions: [String: String] = [:],
    regionStatus: [String: String] = [:],
    operations: [String: [String: String]] = [:],
    management: String = "https://api.foxlogin.app"
) -> [String: Any] {
    var regions: [String: Any] = [:]
    var hosts = ["EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app"]
    for (code, host) in extraRegions { hosts[code] = host }
    for (code, host) in hosts {
        regions[code] = ["host": host, "jwks_uri": host + "/.well-known/jwks.json", "status": regionStatus[code] ?? "active"]
    }
    var ops: [String: Any] = ["client.sign_in": ["method": "POST", "path": "/v1/client/sign_in", "server": "region"]]
    for (name, op) in operations { ops[name] = op }
    return [
        "version": 1,
        "issuer": "https://api.foxlogin.app",
        "management_api": management,
        "callback": "https://callback.foxlogin.app",
        "default_region": "EU",
        "regions": regions,
        "jwks_uris": hosts.keys.sorted().map { hosts[$0]! + "/.well-known/jwks.json" },
        "operations": ops,
        "a_field_from_the_future": ["ignored": true],
    ]
}

private struct Sent: Sendable {
    let host: String
    let method: String
    /// Percent-encoded path (and query).
    let target: String
    let headers: [String: String]
}

/// What the document URL answers: status, body, headers.
private struct DocumentAnswer: Sendable {
    let status: Int
    let body: Data
    let headers: [String: String]

    static func ok(_ doc: [String: Any], etag: String = #""v1""#, cacheControl: String? = "public, max-age=300") -> DocumentAnswer {
        var headers = ["Content-Type": "application/json", "ETag": etag]
        if let cacheControl { headers["Cache-Control"] = cacheControl }
        return DocumentAnswer(status: 200, body: try! JSONSerialization.data(withJSONObject: doc), headers: headers)
    }

    static let notModified = DocumentAnswer(status: 304, body: Data(), headers: ["ETag": #""v1""#, "Cache-Control": "public, max-age=300"])
    static let unavailable = DocumentAnswer(
        status: 503,
        body: Data(#"{"error":{"code":"discovery_unavailable","message":"down"}}"#.utf8),
        headers: ["Content-Type": "application/json"]
    )
}

private final class DiscoveryNet: FoxLoginTransport, @unchecked Sendable {
    let answer: LockedBox<DocumentAnswer>
    let sent = LockedBox<[Sent]>([])

    init(_ answer: DocumentAnswer) {
        self.answer = LockedBox(answer)
    }

    var documentFetches: [Sent] { sent.value.filter { $0.target.hasPrefix(documentPath) } }
    /// Calls to the end-user API, without the document and the application
    /// config (read once for the country → region map).
    var apiCalls: [Sent] { sent.value.filter { !$0.target.hasPrefix(documentPath) && $0.target != "/v1/client/app" } }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        var headers: [String: String] = [:]
        for (k, v) in request.allHTTPHeaderFields ?? [:] { headers[k.lowercased()] = v }
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        let target = components.percentEncodedPath + (components.percentEncodedQuery.map { "?" + $0 } ?? "")
        let method = request.httpMethod ?? "GET"
        sent.value.append(Sent(host: url.host ?? "", method: method, target: target, headers: headers))
        if url.path == documentPath {
            let a = answer.value
            return (a.body, HTTPURLResponse(url: url, statusCode: a.status, httpVersion: "HTTP/1.1", headerFields: a.headers)!)
        }
        let (status, body) = respond(method: method, path: url.path, host: url.host ?? "")
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        return (Data(body.utf8), response)
    }

    private func respond(method: String, path: String, host: String) -> (Int, String) {
        let region = host.split(separator: ".").first.map { String($0).uppercased() } ?? "EU"
        if path.hasSuffix("/client/profile") { return (200, userJSON(region: region == "US1" ? "US" : region)) }
        if path.hasSuffix("/client/sign_in") {
            return (200, #"{"user":\#(userJSON(region: "EU")),"session_id":"ses_1","access_token":"\#(accessToken(region: "EU"))","refresh_token":"rt1","token_type":"Bearer","expires_in":600}"#)
        }
        if path.hasSuffix("/client/sign_up") { return (202, #"{"status":"verification_sent"}"#) }
        if path.hasPrefix("/v1/client/future/") { return (200, #"{"ok":true,"host":"\#(host)"}"#) }
        if path == "/v1/client/sessions" { return (200, #"{"data":[]}"#) }
        if path.hasPrefix("/v1/client/sessions/") { return (204, "") }
        if path == "/v1/client/app" {
            return (200, #"{"id":"app_1","name":"Demo","region":"EU","sign_in":{"password":true,"email_code":true},"providers":{"google":{"enabled":false}},"user_fields":{"fields":{},"custom":[]},"country_restriction":{"mode":"all","countries":[]},"regions":{"hosts":{},"countries":{"US":"US","TR":"TR"},"default":"EU"}}"#)
        }
        return (404, #"{"error":{"code":"not_found","message":"\#(method) \#(path)"}}"#)
    }
}

/// A controllable clock for the document's `max-age`.
private final class Clock: @unchecked Sendable {
    let now = LockedBox(Date(timeIntervalSince1970: 2_000_000_000))
    func advance(_ seconds: TimeInterval) { now.value = now.value.addingTimeInterval(seconds) }
}

private func client(
    _ net: DiscoveryNet,
    storage: SessionStorage = MemorySessionStorage(),
    clock: Clock? = nil,
    baseURL: URL? = nil,
    allowedHosts: [String] = []
) async throws -> FoxLoginClient {
    let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", baseURL: baseURL, storage: storage, transport: net, allowedHosts: allowedHosts)
    if let clock {
        await fox.discovery.setClock { clock.now.value }
    }
    return fox
}

final class DiscoveryTests: XCTestCase {
    // MARK: Regions and paths from the document

    /// A region that exists only in the document (US, at a host the SDK
    /// cannot guess) is used for the account's calls without a code change.
    func testRegionOnlyInTheDocumentIsUsed() async throws {
        let net = DiscoveryNet(.ok(document(extraRegions: ["US": "https://us1.auth.foxlogin.app"])))
        let fox = try await client(net, storage: try await signedIn(region: "US"))
        let user = try await fox.getProfile()
        XCTAssertEqual(user.region, "US")
        XCTAssertEqual(net.apiCalls.map(\.host), ["us1.auth.foxlogin.app"])
        let accountHost = await fox.accountHost()
        XCTAssertEqual(accountHost, "https://us1.auth.foxlogin.app")
    }

    /// A path moved in the document is where the typed method goes.
    func testPathMovedInTheDocumentIsUsed() async throws {
        let doc = document(operations: [
            "client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"],
            "client.sign_in": ["method": "POST", "path": "/v2/client/sign_in", "server": "region"],
        ])
        let net = DiscoveryNet(.ok(doc))
        let fox = try await client(net)
        _ = try await fox.signIn(email: "a@example.com", password: "pw-long-enough")
        _ = try await fox.getProfile()
        let targets = net.apiCalls.map { "\($0.method) \($0.target)" }
        XCTAssertTrue(targets.contains("POST /v2/client/sign_in"), "\(targets)")
        XCTAssertTrue(targets.contains("GET /v2/client/profile"), "\(targets)")
        XCTAssertFalse(targets.contains { $0.contains("/v1/client/sign_in") || $0.contains("/v1/client/profile") }, "\(targets)")
        // Read once, then from memory.
        XCTAssertEqual(net.documentFetches.count, 1)
        XCTAssertEqual(net.documentFetches.first?.host, "eu.auth.foxlogin.app")
    }

    /// A region the document lists with a status this SDK does not treat as
    /// open gets no new sign-ups: the sign-up goes to the entry host.
    func testRegionThatIsNotActiveGetsNoNewSignUps() async throws {
        let net = DiscoveryNet(.ok(document(extraRegions: ["US": "https://us1.auth.foxlogin.app"], regionStatus: ["US": "planned"])))
        let fox = try await client(net)
        try await fox.signUp(email: "a@example.com", password: "pw-long-enough", country: "US")
        let signUps = net.apiCalls.filter { $0.target == "/v1/client/sign_up" }
        XCTAssertEqual(signUps.map(\.host), ["eu.auth.foxlogin.app"])

        // The same region, active: the sign-up goes there.
        let open = DiscoveryNet(.ok(document(extraRegions: ["US": "https://us1.auth.foxlogin.app"])))
        try await client(open).signUp(email: "a@example.com", password: "pw-long-enough", country: "US")
        XCTAssertEqual(open.apiCalls.filter { $0.target == "/v1/client/sign_up" }.map(\.host), ["us1.auth.foxlogin.app"])
    }

    // MARK: request(…)

    /// `request` reaches an operation the SDK has no method for, with the
    /// publishable key, the access token and the account's region.
    func testRequestReachesAnOperationTheSdkHasNoMethodFor() async throws {
        let doc = document(
            extraRegions: ["US": "https://us1.auth.foxlogin.app"],
            operations: [
                "client.future.thing": ["method": "PUT", "path": "/v1/client/future/{thing_id}", "server": "region"],
                "client.sessions.revoke": ["method": "DELETE", "path": "/v1/client/sessions/{session_id}", "server": "region"],
            ]
        )
        let net = DiscoveryNet(.ok(doc))
        let fox = try await client(net, storage: try await signedIn(region: "US"))
        let answer = try await fox.request("client.future.thing", params: ["thing_id": "a b/c"], query: ["x": "1&2"], body: ["n": 1])
        XCTAssertEqual(answer, .object(["ok": true, "host": "us1.auth.foxlogin.app"]))
        let call = try XCTUnwrap(net.apiCalls.last)
        XCTAssertEqual(call.method, "PUT")
        XCTAssertEqual(call.host, "us1.auth.foxlogin.app")
        XCTAssertEqual(call.target, "/v1/client/future/a%20b%2Fc?x=1%262")
        XCTAssertEqual(call.headers["x-fox-publishable-key"], "pk_live_eu_x")
        XCTAssertEqual(call.headers["authorization"], "Bearer \(accessToken(region: "US"))")

        // An operation of the document but not of the SDK (204 → nil).
        let none = try await fox.request("client.sessions.revoke", params: ["session_id": "ses_2"])
        XCTAssertNil(none)
        XCTAssertEqual(net.apiCalls.last?.target, "/v1/client/sessions/ses_2")
        XCTAssertEqual(net.apiCalls.last?.method, "DELETE")
    }

    func testRequestSignedOutGoesToTheEntryHostWithoutAToken() async throws {
        let doc = document(operations: ["client.sessions.list": ["method": "GET", "path": "/v1/client/sessions", "server": "region"]])
        let net = DiscoveryNet(.ok(doc))
        let fox = try await client(net)
        let answer = try await fox.request("client.sessions.list")
        XCTAssertEqual(answer, .object(["data": .array([])]))
        XCTAssertEqual(net.apiCalls.last?.host, "eu.auth.foxlogin.app")
        XCTAssertNil(net.apiCalls.last?.headers["authorization"])
    }

    func testRequestRefusesUnknownMissingAndNonRegionOperations() async throws {
        let doc = document(operations: [
            "users.get": ["method": "GET", "path": "/v1/applications/{app_id}/users/{user_id}", "server": "management"],
            "oauth.callback": ["method": "GET", "path": "/v1/oauth/{provider}/callback", "server": "callback"],
            "client.future.thing": ["method": "GET", "path": "/v1/client/future/{thing_id}", "server": "region"],
        ])
        let net = DiscoveryNet(.ok(doc))
        let fox = try await client(net)
        for (op, code) in [
            ("no.such.operation", "unknown_operation"),
            ("users.get", "operation_not_callable"),
            ("oauth.callback", "operation_not_callable"),
            ("hosted.sign_in", "operation_not_callable"),
        ] {
            do {
                _ = try await fox.request(op, params: ["app_id": "a", "user_id": "u", "provider": "p"])
                XCTFail("\(op) should fail")
            } catch let error as FoxLoginError {
                XCTAssertEqual(error.code, code, op)
            }
        }
        do {
            _ = try await fox.request("client.future.thing")
            XCTFail("missing thing_id should fail")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_request")
        }
        XCTAssertTrue(net.apiCalls.isEmpty, "nothing was sent: \(net.apiCalls.map(\.target))")

        let url = try await fox.operationURL("hosted.sign_in", query: ["state": "s 1"])
        XCTAssertEqual(url.absoluteString, "https://eu.auth.foxlogin.app/hosted/sign-in?state=s%201")
    }

    // MARK: Fallback chain

    /// Discovery down and no copy: the built-in hosts and paths.
    func testWithoutACopyTheBuiltInsAreUsed() async throws {
        let net = DiscoveryNet(.unavailable)
        let fox = try await client(net, storage: try await signedIn(region: "TR"))
        _ = try await fox.getProfile()
        _ = try await fox.getProfile()
        XCTAssertEqual(net.apiCalls.map { "\($0.host) \($0.target)" }, [
            "tr.auth.foxlogin.app /v1/client/profile",
            "tr.auth.foxlogin.app /v1/client/profile",
        ])
        // A failed fetch is not repeated on every call.
        XCTAssertEqual(net.documentFetches.count, 1)
    }

    /// A copy that expired while discovery is down keeps being used.
    func testAnExpiredCopyIsUsedWhileDiscoveryIsDown() async throws {
        let doc = document(operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]])
        let net = DiscoveryNet(.ok(doc))
        let clock = Clock()
        let fox = try await client(net, storage: try await signedIn(region: "EU"), clock: clock)
        _ = try await fox.getProfile()
        net.answer.value = .unavailable
        clock.advance(301)
        _ = try await fox.getProfile()
        await fox.discovery.waitForRefresh()
        _ = try await fox.getProfile()
        XCTAssertEqual(net.documentFetches.count, 2, "one revalidation, then the failure cooldown")
        XCTAssertEqual(net.apiCalls.map(\.target), ["/v2/client/profile", "/v2/client/profile", "/v2/client/profile"])
    }

    /// The copy is kept in the session storage: a new client with discovery
    /// down uses it.
    func testAStoredCopyIsUsedByANewClientWhileDiscoveryIsDown() async throws {
        let doc = document(
            extraRegions: ["US": "https://us1.auth.foxlogin.app"],
            operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]]
        )
        let storage = try await signedIn(region: "US")
        let first = DiscoveryNet(.ok(doc))
        _ = try await client(first, storage: storage).getProfile()

        let second = DiscoveryNet(.unavailable)
        let fox = try await client(second, storage: storage)
        _ = try await fox.getProfile()
        XCTAssertEqual(second.apiCalls.map { "\($0.host) \($0.target)" }, ["us1.auth.foxlogin.app /v2/client/profile"])
        // The stored copy was fresh: not fetched again.
        XCTAssertEqual(second.documentFetches.count, 0)
    }

    // MARK: Host check

    /// A document naming a host outside foxlogin.app is not used.
    func testADocumentWithAForeignHostIsRefused() async throws {
        let bad = document(
            extraRegions: ["US": "https://evil.example.com"],
            operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]]
        )
        let net = DiscoveryNet(.ok(bad))
        let fox = try await client(net, storage: try await signedIn(region: "US"))
        _ = try await fox.getProfile()
        XCTAssertEqual(net.apiCalls.map { "\($0.host) \($0.target)" }, ["us.auth.foxlogin.app /v1/client/profile"])

        for management in ["https://api.foxlogin.app.evil.com", "http://api.foxlogin.app", "https://user@api.foxlogin.app"] {
            let net = DiscoveryNet(.ok(document(management: management)))
            let fox = try await client(net)
            let used = await fox.refreshDiscovery()
            XCTAssertNil(used, management)
        }
    }

    /// The previous copy stays when a newer document fails the check.
    func testAForeignHostKeepsThePreviousCopy() async throws {
        let good = document(
            extraRegions: ["US": "https://us1.auth.foxlogin.app"],
            operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]]
        )
        let net = DiscoveryNet(.ok(good))
        let clock = Clock()
        let fox = try await client(net, storage: try await signedIn(region: "US"), clock: clock)
        _ = try await fox.getProfile()
        net.answer.value = .ok(document(extraRegions: ["US": "https://evil.example.com"]), etag: #""v2""#)
        clock.advance(301)
        _ = try await fox.getProfile()
        await fox.discovery.waitForRefresh()
        _ = try await fox.getProfile()
        XCTAssertEqual(Set(net.apiCalls.map { "\($0.host) \($0.target)" }), ["us1.auth.foxlogin.app /v2/client/profile"])
    }

    /// http://localhost is refused unless allowed; `allowedHosts` admits a
    /// custom domain; `http` stays refused for other hosts even when listed.
    func testLocalhostAndAllowedHosts() async throws {
        let local = document(extraRegions: ["US": "http://localhost:8083"])
        var fox = try await client(DiscoveryNet(.ok(local)))
        var used = await fox.refreshDiscovery()
        XCTAssertNil(used)

        fox = try await client(DiscoveryNet(.ok(local)), allowedHosts: ["http://localhost"])
        used = await fox.refreshDiscovery()
        XCTAssertEqual(used?.regions["US"]?.host, "http://localhost:8083")

        // A base URL on 127.0.0.1 trusts that host (tests, self-hosting).
        let loopback = document(extraRegions: ["US": "http://127.0.0.1:9"])
        fox = try await client(DiscoveryNet(.ok(loopback)), baseURL: URL(string: "http://127.0.0.1:8081")!)
        used = await fox.refreshDiscovery()
        XCTAssertEqual(used?.regions["US"]?.host, "http://127.0.0.1:9")

        let custom = document(extraRegions: ["US": "https://us.auth.example.com"])
        fox = try await client(DiscoveryNet(.ok(custom)))
        used = await fox.refreshDiscovery()
        XCTAssertNil(used)
        fox = try await client(DiscoveryNet(.ok(custom)), allowedHosts: ["auth.example.com"])
        used = await fox.refreshDiscovery()
        XCTAssertEqual(used?.regions["US"]?.host, "https://us.auth.example.com")

        let policy = HostPolicy(allowed: ["http://10.0.0.5", "http://localhost"], explicit: [])
        XCTAssertFalse(policy.allows("http://10.0.0.5:8080"))
        XCTAssertFalse(policy.allows("http://evil.localhost"))
        XCTAssertTrue(policy.allows("http://localhost:1234"))
        XCTAssertFalse(policy.allows("https://localhost"))
        XCTAssertFalse(policy.allows("ftp://eu.auth.foxlogin.app"))
        XCTAssertTrue(policy.allows("https://foxlogin.app"))
        XCTAssertFalse(policy.allows("https://notfoxlogin.app"))
    }

    // MARK: Cache

    /// Revalidation sends the ETag; `304` keeps the copy.
    func testRevalidationSendsTheETagAnd304KeepsTheCopy() async throws {
        let doc = document(operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]])
        let net = DiscoveryNet(.ok(doc, etag: #""abc""#))
        let clock = Clock()
        let fox = try await client(net, storage: try await signedIn(region: "EU"), clock: clock)
        _ = try await fox.getProfile()
        XCTAssertNil(net.documentFetches[0].headers["if-none-match"])

        net.answer.value = .notModified
        clock.advance(301)
        _ = try await fox.getProfile()
        await fox.discovery.waitForRefresh()
        XCTAssertEqual(net.documentFetches.count, 2)
        XCTAssertEqual(net.documentFetches[1].headers["if-none-match"], #""abc""#)

        // The 304 made the copy fresh again: no fetch within max-age.
        clock.advance(299)
        _ = try await fox.getProfile()
        XCTAssertEqual(net.documentFetches.count, 2)
        XCTAssertEqual(net.apiCalls.map(\.target), ["/v2/client/profile", "/v2/client/profile", "/v2/client/profile"])
    }

    /// No fetch within `max-age`; after it the new document is used.
    func testCacheExpiry() async throws {
        let net = DiscoveryNet(.ok(document(), cacheControl: "public, max-age=60"))
        let clock = Clock()
        let fox = try await client(net, storage: try await signedIn(region: "EU"), clock: clock)
        _ = try await fox.getProfile()
        clock.advance(59)
        _ = try await fox.getProfile()
        XCTAssertEqual(net.documentFetches.count, 1)

        let moved = document(operations: ["client.profile.get": ["method": "GET", "path": "/v2/client/profile", "server": "region"]])
        net.answer.value = .ok(moved, etag: #""v2""#)
        clock.advance(2)
        _ = try await fox.getProfile() // served from the stale copy, revalidated in the background
        await fox.discovery.waitForRefresh()
        _ = try await fox.getProfile()
        XCTAssertEqual(net.documentFetches.count, 2)
        XCTAssertEqual(net.apiCalls.map(\.target), ["/v1/client/profile", "/v1/client/profile", "/v1/client/profile", "/v2/client/profile"])
    }

    func testCacheControlParsing() {
        XCTAssertEqual(Discovery.maxAge("public, max-age=300"), 300)
        XCTAssertEqual(Discovery.maxAge("no-store"), 0)
        XCTAssertEqual(Discovery.maxAge("no-cache, max-age=300"), 0)
        XCTAssertNil(Discovery.maxAge(nil))
        XCTAssertNil(Discovery.maxAge("public"))
    }

    func testDocumentValidation() {
        XCTAssertNotNil(DiscoveryDocument.parse(document()))
        var wrongVersion = document()
        wrongVersion["version"] = 2
        XCTAssertNil(DiscoveryDocument.parse(wrongVersion))
        var noOperations = document()
        noOperations.removeValue(forKey: "operations")
        XCTAssertNil(DiscoveryDocument.parse(noOperations))
        let badPath = document(operations: ["x.y": ["method": "GET", "path": "no-slash", "server": "region"]])
        XCTAssertNil(DiscoveryDocument.parse(badPath))
        let badMethod = document(operations: ["x.y": ["method": "TRACE", "path": "/x", "server": "region"]])
        XCTAssertNil(DiscoveryDocument.parse(badMethod))
    }
}

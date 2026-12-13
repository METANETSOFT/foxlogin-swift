import Crypto
import Foundation
import FoxLogin
import FoxLoginServer
import XCTest
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// FOXLOGIN_BASE_URL (SDK-SPEC "FOXLOGIN_BASE_URL environment variable"): the deployment root
// where the discovery document is read. Explicit options win; then the variable; then the
// built-in hosts. A fake network answers the document, the app config and a key set.

private let envName = "FOXLOGIN_BASE_URL"

/// A document of the deployment at `root`: one EU region at a host only this document names.
private func envDocument(root: String) -> [String: Any] {
    [
        "version": 1,
        "issuer": root,
        "management_api": root,
        "callback": root,
        "default_region": "EU",
        "regions": ["EU": ["host": "https://eu-auth-env.foxlogin.app", "jwks_uri": "https://eu-auth-env.foxlogin.app/.well-known/jwks.json", "status": "active"]],
        "jwks_uris": ["https://eu-auth-env.foxlogin.app/.well-known/jwks.json"],
        "operations": ["client.app": ["method": "GET", "path": "/v1/client/app", "server": "region"]],
    ]
}

private let appJSON = #"{"id":"app_1","name":"Demo","region":"EU","sign_in":{"password":true,"email_code":true},"providers":{"google":{"enabled":false}},"user_fields":{"fields":{},"custom":[]},"country_restriction":{"mode":"all","countries":[]},"regions":{"hosts":{},"countries":{},"default":"EU"}}"#

private final class EnvNet: FoxLoginTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [String] = []
    let root: String
    let jwks: Data

    init(root: String, jwks: Data = Data(#"{"keys":[]}"#.utf8)) {
        self.root = root
        self.jwks = jwks
    }

    /// Full URLs, in order.
    var calls: [String] {
        lock.lock(); defer { lock.unlock() }
        return recorded
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        lock.lock(); recorded.append(url.absoluteString); lock.unlock()
        let body: Data
        var headers = ["Content-Type": "application/json"]
        if url.path == "/.well-known/foxlogin-configuration" {
            body = try JSONSerialization.data(withJSONObject: envDocument(root: root))
            headers["Cache-Control"] = "max-age=300"
        } else if url.path == "/.well-known/jwks.json" {
            body = jwks
        } else {
            body = Data(appJSON.utf8)
        }
        return (body, HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!)
    }
}

final class BaseUrlEnvTests: XCTestCase {
    private var saved: String?

    override func setUp() {
        saved = ProcessInfo.processInfo.environment[envName]
    }

    override func tearDown() {
        if let saved { setenv(envName, saved, 1) } else { unsetenv(envName) }
    }

    private func setEnv(_ value: String?) {
        if let value { setenv(envName, value, 1) } else { unsetenv(envName) }
    }

    func testTheValueIsTrimmedAndEmptyMeansUnset() {
        XCTAssertEqual(foxLoginBaseURLFromEnvironment([envName: "  https://api-env.foxlogin.app//  "])?.absoluteString,
                       "https://api-env.foxlogin.app")
        XCTAssertNil(foxLoginBaseURLFromEnvironment([envName: "   "]))
        XCTAssertNil(foxLoginBaseURLFromEnvironment([envName: ""]))
        XCTAssertNil(foxLoginBaseURLFromEnvironment([:]))
    }

    func testClientReadsTheDocumentFromTheVariableAndTakesRegionHostsFromIt() async throws {
        setEnv("https://api-env.foxlogin.app/")
        let net = EnvNet(root: "https://api-env.foxlogin.app")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: net)
        _ = try await fox.getAppConfig()
        XCTAssertEqual(net.calls.first, "https://api-env.foxlogin.app/.well-known/foxlogin-configuration")
        // The variable is the deployment root, not the entry host: the region host comes from the document.
        XCTAssertEqual(net.calls.dropFirst().first, "https://eu-auth-env.foxlogin.app/v1/client/app")
    }

    func testAnExplicitDiscoveryURLWinsOverTheVariable() async throws {
        setEnv("https://api-env.foxlogin.app")
        let net = EnvNet(root: "https://api-other.foxlogin.app")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: net,
                                     discoveryURL: URL(string: "https://api-other.foxlogin.app")!)
        _ = try await fox.getAppConfig()
        XCTAssertEqual(net.calls.first, "https://api-other.foxlogin.app/.well-known/foxlogin-configuration")
    }

    func testAnExplicitBaseURLWinsOverTheVariable() async throws {
        setEnv("https://api-env.foxlogin.app")
        let net = EnvNet(root: "https://base.foxlogin.app")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", baseURL: URL(string: "https://base.foxlogin.app")!, transport: net)
        _ = try await fox.getAppConfig()
        XCTAssertEqual(net.calls.first, "https://base.foxlogin.app/.well-known/foxlogin-configuration")
        XCTAssertFalse(net.calls.contains { $0.hasPrefix("https://api-env.foxlogin.app") })
    }

    func testAnEmptyVariableIsIgnored() async throws {
        setEnv("  ")
        let net = EnvNet(root: "https://api.foxlogin.app")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: net)
        _ = try await fox.getAppConfig()
        XCTAssertEqual(net.calls.first, "https://eu.auth.foxlogin.app/.well-known/foxlogin-configuration")
    }

    /// The server side of the admin rule: this package has no management client, so the variable
    /// is the base of `FoxTokenVerifier`'s discovery (issuer and key sets).
    func testVerifierReadsIssuerAndKeySetsFromTheVariable() async throws {
        setEnv("https://api-env2.foxlogin.app")
        let privateKey = Curve25519.Signing.PrivateKey()
        let x = Self.b64(privateKey.publicKey.rawRepresentation)
        let jwks = Data(#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"env-1","x":"\#(x)"}]}"#.utf8)
        let net = EnvNet(root: "https://api-env2.foxlogin.app", jwks: jwks)
        let token = try Self.token(privateKey, kid: "env-1", issuer: "https://api-env2.foxlogin.app")

        let claims = try await FoxTokenVerifier(transport: net).verify(token, applicationId: "app_1")
        XCTAssertEqual(claims.sub, "usr_eu_1")
        XCTAssertEqual(net.calls, [
            "https://api-env2.foxlogin.app/.well-known/foxlogin-configuration",
            "https://eu-auth-env.foxlogin.app/.well-known/jwks.json",
        ])

        // An explicit discoveryURL wins over the variable.
        let other = EnvNet(root: "https://api-env2.foxlogin.app", jwks: jwks)
        _ = try await FoxTokenVerifier(transport: other, discoveryURL: URL(string: "https://api-other.foxlogin.app")!).verify(token, applicationId: "app_1")
        XCTAssertEqual(other.calls.first, "https://api-other.foxlogin.app/.well-known/foxlogin-configuration")
    }

    func testVerifierWithoutTheVariableUsesTheBuiltIns() async throws {
        setEnv(nil)
        let net = EnvNet(root: "https://api.foxlogin.app")
        let privateKey = Curve25519.Signing.PrivateKey()
        let token = try Self.token(privateKey, kid: "k", issuer: "https://api.foxlogin.app")
        _ = try? await FoxTokenVerifier(transport: net).verify(token, applicationId: "app_1")
        XCTAssertEqual(net.calls, [foxLoginJWKSURL])
    }

    private static func b64(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func token(_ key: Curve25519.Signing.PrivateKey, kid: String, issuer: String) throws -> String {
        let now = Int(Date().timeIntervalSince1970)
        let header = try JSONSerialization.data(withJSONObject: ["alg": "EdDSA", "typ": "JWT", "kid": kid], options: [.sortedKeys])
        let claims = try JSONSerialization.data(withJSONObject: [
            "iss": issuer, "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1", "iat": now, "exp": now + 600,
        ] as [String: Any], options: [.sortedKeys])
        let input = "\(b64(header)).\(b64(claims))"
        let signature = try key.signature(for: Data(input.utf8))
        return "\(input).\(b64(signature))"
    }
}

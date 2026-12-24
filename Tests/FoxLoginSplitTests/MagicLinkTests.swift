import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
// `FoxLoginHosted` is not imported (nor a dependency of this target): `Pkce` and `createPkce()`
// come with `FoxLoginMagicLink`.
import FoxLoginFrontend
import FoxLoginMagicLink

/// Binds a link to the challenge it was asked with, like the real server: another verifier (or
/// none) gets `link_other_browser`. Records the body of every sign-in-link call.
private final class LinkServer: FoxLoginTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var challenge: String?
    private var recorded: [(path: String, body: [String: String])] = []
    let mfa: Bool

    init(mfa: Bool = false) { self.mfa = mfa }

    /// The bodies sent to `…/sign_in/magic_link<suffix>`.
    func bodies(_ suffix: String) -> [[String: String]] {
        lock.lock(); defer { lock.unlock() }
        return recorded.filter { $0.path == "/v1/client/sign_in/magic_link" + suffix }.map(\.body)
    }

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return recorded.count
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        let body = request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: String] } ?? [:]
        let (status, answer) = respond(url.path, body)
        return (try JSONSerialization.data(withJSONObject: answer), HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!)
    }

    private func respond(_ path: String, _ body: [String: String]) -> (Int, [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        func fail(_ status: Int, _ code: String) -> (Int, [String: Any]) { (status, ["error": ["code": code, "message": code]]) }
        if path == "/.well-known/foxlogin-configuration" { return fail(404, "not_found") }
        recorded.append((path, body))
        switch path {
        case "/v1/client/locate":
            return (200, ["region": "EU", "host": "https://eu.auth.foxlogin.app"])
        case "/v1/client/sign_in/magic_link":
            guard let sent = body["code_challenge"], sent.count == 43 else { return fail(400, "invalid_code_challenge") }
            challenge = sent
            return (202, ["status": "link_sent"])
        case "/v1/client/sign_in/magic_link/verify", "/v1/client/sign_in/magic_link/code":
            guard let challenge, body["code_verifier"].map({ FoxLoginFrontend.pkceChallenge(of: $0) }) == challenge else {
                return fail(400, "link_other_browser")
            }
            if path.hasSuffix("code"), body["code"] != "123456" { return fail(400, "invalid_code") }
            if mfa { return (200, ["status": "mfa_required", "mfa_token": "mfa_1"]) }
            return (200, [
                "user": [
                    "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
                    "name": NSNull(), "country": "DE", "status": "active", "labels": [String: String](),
                    "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": NSNull(),
                ] as [String: Any],
                "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1", "token_type": "Bearer", "expires_in": 600,
            ])
        default:
            return fail(404, "not_found")
        }
    }
}

private let email = "a@b.com"
private let callback = "myapp://auth"
private let link = URL(string: "myapp://auth?fox_magic=mlt_1&fox_region=eu")!
private let sessionKey = "foxlogin:pk_live_eu_x"
private let magicKey = "foxlogin:pk_live_eu_x:magic"

private func makeFox(_ server: LinkServer, _ storage: SessionStorage) throws -> FoxLoginFrontend {
    try FoxLoginFrontend(publishableKey: "pk_live_eu_x", storage: storage, transport: server)
}

private func now() -> Int { Int(Date().timeIntervalSince1970 * 1000) }

/// The stored verifier and its time.
private func kept(_ storage: SessionStorage) async throws -> (v: String, at: Int)? {
    guard let raw = try await storage.get(magicKey) else { return nil }
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
    XCTAssertEqual(json.keys.sorted(), ["at", "v"])
    return (try XCTUnwrap(json["v"] as? String), try XCTUnwrap(json["at"] as? Int))
}

private func assertSignedIn(_ result: SignInResult?, file: StaticString = #filePath, line: UInt = #line) {
    guard case .signedIn(let user)? = result else { return XCTFail("expected signedIn", file: file, line: line) }
    XCTAssertEqual(user.id, "usr_eu_1", file: file, line: line)
}

private func failure(_ call: () async throws -> Void, file: StaticString = #filePath, line: UInt = #line) async -> FoxLoginError? {
    do {
        try await call()
        XCTFail("expected an error", file: file, line: line)
        return nil
    } catch {
        return error as? FoxLoginError
    }
}

final class MagicLinkTests: XCTestCase {
    func testTheChallengeMatchesRFC7636AppendixB() {
        XCTAssertEqual(
            FoxLoginFrontend.pkceChallenge(of: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        )
        let pkce: Pkce = FoxLoginFrontend.createPkce()
        XCTAssertEqual(pkce.verifier.count, 43)
        XCTAssertEqual(pkce.challenge, FoxLoginFrontend.pkceChallenge(of: pkce.verifier))
        XCTAssertFalse("\(pkce)".contains(pkce.verifier))
    }

    func testSendStoresAVerifierAndSendsItsChallenge() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let before = now()
        let status = try await makeFox(server, storage).sendMagicLink(email: email, redirectURI: callback)
        XCTAssertEqual(status, "link_sent")
        let stored = try await kept(storage)
        let (v, at) = try XCTUnwrap(stored)
        XCTAssertEqual(v.count, 43)
        XCTAssertTrue((before...now()).contains(at))
        XCTAssertEqual(server.bodies(""), [["email": email, "redirect_uri": callback, "code_challenge": FoxLoginFrontend.pkceChallenge(of: v)]])
    }

    func testASecondSendKeepsTheVerifierAndStartsItsTimeAgain() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let old = FoxLoginFrontend.createPkce().verifier
        let at = now() - 14 * 60_000
        try await storage.set(magicKey, value: #"{"v":"\#(old)","at":\#(at)}"#)
        try await makeFox(server, storage).sendMagicLink(email: email, redirectURI: callback)
        let stored = try await kept(storage)
        XCTAssertEqual(stored?.v, old)
        XCTAssertGreaterThan(stored?.at ?? 0, at + 13 * 60_000)
        XCTAssertEqual(server.bodies("").first?["code_challenge"], FoxLoginFrontend.pkceChallenge(of: old))
    }

    func testAnExpiredOrMalformedVerifierIsReplacedAndNeverSent() async throws {
        let old = FoxLoginFrontend.createPkce().verifier
        for raw in [#"{"v":"\#(old)","at":\#(now() - 15 * 60_000 - 1)}"#, #"{"v":"\#(old)"}"#, #"{"v":"","at":\#(now())}"#, "not json"] {
            let (server, storage) = (LinkServer(), MemorySessionStorage())
            try await storage.set(magicKey, value: raw)
            let fox = try makeFox(server, storage)
            // Not used for a code or a link...
            let notStarted = await failure { try await fox.signInWithMagicLinkCode(email: email, code: "123456") }
            XCTAssertEqual(notStarted?.code, "magic_link_not_started")
            _ = await failure { _ = try await fox.handleMagicLinkRedirect(link) }
            XCTAssertEqual(server.bodies("/verify"), [["token": "mlt_1"]])
            // ...and replaced by the next request.
            try await fox.sendMagicLink(email: email, redirectURI: callback)
            let stored = try await kept(storage)
            let v = try XCTUnwrap(stored).v
            XCTAssertNotEqual(v, old)
            XCTAssertEqual(server.bodies("").first?["code_challenge"], FoxLoginFrontend.pkceChallenge(of: v))
        }
    }

    func testLinksAskedForAtTheSameTimeShareOneVerifier() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let fox = try makeFox(server, storage)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<8 { group.addTask { try await fox.sendMagicLink(email: email, redirectURI: callback) } }
            try await group.waitForAll()
        }
        let stored = try await kept(storage)
        let challenge = FoxLoginFrontend.pkceChallenge(of: try XCTUnwrap(stored).v)
        XCTAssertEqual(server.bodies("").map { $0["code_challenge"] }, Array(repeating: challenge, count: 8))
    }

    func testTheLinkAndTheCodeSendTheVerifierAndRemoveItOnSuccess() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let fox = try makeFox(server, storage)
        try await fox.sendMagicLink(email: email, redirectURI: callback)
        let first = try await kept(storage)
        assertSignedIn(try await fox.handleMagicLinkRedirect(link))
        XCTAssertEqual(server.bodies("/verify"), [["token": "mlt_1", "code_verifier": try XCTUnwrap(first).v]])
        var left = try await kept(storage)
        XCTAssertNil(left)
        let session = try await storage.get(sessionKey)
        XCTAssertNotNil(session, "the session stays")

        try await fox.sendMagicLink(email: email, redirectURI: callback)
        let second = try await kept(storage)
        XCTAssertNotEqual(second?.v, first?.v)
        assertSignedIn(try await fox.signInWithMagicLinkCode(email: email, code: "123456"))
        XCTAssertEqual(server.bodies("/code"), [["email": email, "code": "123456", "code_verifier": try XCTUnwrap(second).v]])
        left = try await kept(storage)
        XCTAssertNil(left)
    }

    func testASecondFactorStillOwedIsASuccessToo() async throws {
        let (server, storage) = (LinkServer(mfa: true), MemorySessionStorage())
        let fox = try makeFox(server, storage)
        try await fox.sendMagicLink(email: email, redirectURI: callback)
        let result = try await fox.signInWithMagicLink(token: "mlt_1", region: "eu")
        XCTAssertEqual(result, .mfaRequired(mfaToken: "mfa_1"))
        let left = try await kept(storage)
        XCTAssertNil(left)
    }

    func testAnErrorKeepsTheVerifierAndTheLinkStaysUsable() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let fox = try makeFox(server, storage)
        try await fox.sendMagicLink(email: email, redirectURI: callback)
        let before = try await storage.get(magicKey)
        let wrong = await failure { try await fox.signInWithMagicLinkCode(email: email, code: "000000") }
        XCTAssertEqual(wrong?.code, "invalid_code")
        var after = try await storage.get(magicKey)
        XCTAssertEqual(after, before)

        // Another client asks for the newest link: the stored verifier does not fit it.
        let other = try makeFox(server, MemorySessionStorage())
        try await other.sendMagicLink(email: email, redirectURI: callback)
        let elsewhere = await failure { _ = try await fox.handleMagicLinkRedirect(link) }
        XCTAssertEqual(elsewhere?.code, FoxLoginErrorCode.linkOtherBrowser)
        XCTAssertEqual(elsewhere?.status, 400)
        after = try await storage.get(magicKey)
        XCTAssertEqual(after, before)
        assertSignedIn(try await other.handleMagicLinkRedirect(link))
    }

    func testAPairTheCallerKeepsIsSentAndNotStored() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        let pkce = FoxLoginFrontend.createPkce()
        try await makeFox(server, storage).sendMagicLink(email: email, redirectURI: callback, codeChallenge: pkce.challenge)
        XCTAssertEqual(server.bodies(""), [["email": email, "redirect_uri": callback, "code_challenge": pkce.challenge]])
        let stored = try await kept(storage)
        XCTAssertNil(stored)

        // Any client with the verifier can finish, by redirect, token or code; a stored one stays.
        let otherStorage = MemorySessionStorage()
        let raw = #"{"v":"\#(FoxLoginFrontend.createPkce().verifier)","at":\#(now())}"#
        try await otherStorage.set(magicKey, value: raw)
        let other = try makeFox(server, otherStorage)
        let social = try await other.handleMagicLinkRedirect(URL(string: "myapp://auth?fox_code=c1")!, codeVerifier: pkce.verifier)
        XCTAssertNil(social)
        assertSignedIn(try await other.handleMagicLinkRedirect(link, codeVerifier: pkce.verifier))
        assertSignedIn(try await other.signInWithMagicLink(token: "mlt_1", codeVerifier: pkce.verifier))
        assertSignedIn(try await other.signInWithMagicLinkCode(email: email, code: "123456", codeVerifier: pkce.verifier))
        XCTAssertEqual((server.bodies("/verify") + server.bodies("/code")).map { $0["code_verifier"] }, Array(repeating: pkce.verifier, count: 3))
        let after = try await otherStorage.get(magicKey)
        XCTAssertEqual(after, raw)
    }

    func testACodeWithoutARequestSendsNothing() async throws {
        let server = LinkServer()
        let fox = try makeFox(server, MemorySessionStorage())
        let error = await failure { try await fox.signInWithMagicLinkCode(email: email, code: "123456") }
        XCTAssertEqual(error?.code, FoxLoginErrorCode.magicLinkNotStarted)
        XCTAssertEqual(error?.status, 0)
        XCTAssertEqual(error?.message, "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.")
        XCTAssertEqual(server.count, 0)
    }

    func testASecondClientOnTheSameStorageFindsTheVerifier() async throws {
        let (server, storage) = (LinkServer(), MemorySessionStorage())
        try await makeFox(server, storage).sendMagicLink(email: email, redirectURI: callback)
        assertSignedIn(try await makeFox(server, storage).handleMagicLinkRedirect(link))
        let left = try await kept(storage)
        XCTAssertNil(left)
    }
}

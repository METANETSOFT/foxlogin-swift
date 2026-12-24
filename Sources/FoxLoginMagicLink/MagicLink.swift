import Foundation
import FoxLoginFrontend
@_exported import FoxLoginPkce
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Sign-in links emailed to the user: product `FoxLoginMagicLink`. Linked only when
// imported (`import FoxLoginMagicLink`, or `import FoxLogin`).
//
// A link works once, for 15 minutes, and only where it was asked for: `sendMagicLink` makes a
// PKCE verifier, keeps it in the client's `SessionStorage` and sends its challenge; the sign-in
// calls send the verifier. Code that keeps the verifier itself (a server with many visitors)
// uses the `codeChallenge:` and `codeVerifier:` forms, which store nothing.
//
// The forms with an extra argument are `@_disfavoredOverload`, so that a bare
// `fox.sendMagicLink` still names the method it named before they existed.

struct MagicLinkRequest: Encodable {
    let email: String
    let redirectURI: String
    let codeChallenge: String
    enum CodingKeys: String, CodingKey {
        case email
        case redirectURI = "redirect_uri"
        case codeChallenge = "code_challenge"
    }
}

struct MagicLinkVerifyRequest: Encodable {
    let token: String
    /// Left out of the body when `nil`.
    let codeVerifier: String?
    enum CodingKeys: String, CodingKey {
        case token
        case codeVerifier = "code_verifier"
    }
}

struct MagicLinkCodeRequest: Encodable {
    let email: String
    let code: String
    let codeVerifier: String
    enum CodingKeys: String, CodingKey {
        case email, code
        case codeVerifier = "code_verifier"
    }
}

/// The stored verifier and when a link was last asked for (Unix milliseconds).
struct StoredMagicVerifier: Codable {
    let v: String
    let at: Int64

    /// How long it is kept after the last request: as long as a link works.
    static let lifeMillis: Int64 = 15 * 60 * 1000
    static func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
}

extension FoxLoginFrontend {
    /// Emails a sign-in link that opens `redirectURI` (one of the
    /// application's redirect URLs) with `fox_magic` and `fox_region`; read
    /// it with `handleRedirect(_:expectedState:)` or
    /// `handleMagicLinkRedirect(_:)`. The same email has a six-digit code for
    /// `signInWithMagicLinkCode(email:code:)`. Returns `link_sent`, also when
    /// the address has no account.
    ///
    /// Keeps a PKCE verifier in the client's storage for 15 minutes; asking
    /// again keeps the same verifier, so an earlier link still works. A
    /// server must not share one client between visitors this way: see
    /// `sendMagicLink(email:redirectURI:codeChallenge:)`.
    @discardableResult
    public func sendMagicLink(email: String, redirectURI: String) async throws -> String {
        let host = try await hostForEmail(email)
        let challenge = Self.pkceChallenge(of: try await startMagicVerifier())
        return try await requestMagicLink(email: email, redirectURI: redirectURI, codeChallenge: challenge, host: host)
    }

    /// `sendMagicLink(email:redirectURI:)` for code that keeps the verifier
    /// itself: sends `codeChallenge` (from `createPkce()`) and stores
    /// nothing. Pass the pair's `verifier` to
    /// `handleMagicLinkRedirect(_:codeVerifier:)`,
    /// `signInWithMagicLink(token:region:codeVerifier:)` or
    /// `signInWithMagicLinkCode(email:code:codeVerifier:)`.
    @discardableResult
    @_disfavoredOverload
    public func sendMagicLink(email: String, redirectURI: String, codeChallenge: String) async throws -> String {
        let host = try await hostForEmail(email)
        return try await requestMagicLink(email: email, redirectURI: redirectURI, codeChallenge: codeChallenge, host: host)
    }

    private func requestMagicLink(email: String, redirectURI: String, codeChallenge: String, host: String) async throws -> String {
        let body = MagicLinkRequest(email: email, redirectURI: redirectURI, codeChallenge: codeChallenge)
        return try await status("client.sign_in.magic_link", body: body, host: host, fallback: "link_sent")
    }

    /// Signs in with the `fox_magic` token of a sign-in link, at the host of
    /// its `fox_region`, with the verifier `sendMagicLink(email:redirectURI:)`
    /// stored. A client that did not ask for the link gets
    /// `link_other_browser` (`FoxLoginErrorCode.linkOtherBrowser`): nobody is
    /// signed in and the link stays usable. The stored verifier is removed
    /// when the sign-in succeeds, also when a second factor is still needed.
    /// Resolves like `signIn`.
    @discardableResult
    public func signInWithMagicLink(token: String, region: String? = nil) async throws -> SignInResult {
        let result = try await verifyMagicLink(token: token, region: region, codeVerifier: try await storedMagicVerifier())
        await forgetMagicVerifier()
        return result
    }

    /// `signInWithMagicLink(token:region:)` with a verifier your code kept:
    /// the one whose challenge was given to
    /// `sendMagicLink(email:redirectURI:codeChallenge:)`.
    @discardableResult
    @_disfavoredOverload
    public func signInWithMagicLink(token: String, region: String? = nil, codeVerifier: String) async throws -> SignInResult {
        try await verifyMagicLink(token: token, region: region, codeVerifier: codeVerifier)
    }

    private func verifyMagicLink(token: String, region: String?, codeVerifier: String?) async throws -> SignInResult {
        var host = await resolvedEntryHost()
        if let region, !region.isEmpty { host = await hostOf(region) }
        let body = MagicLinkVerifyRequest(token: token, codeVerifier: codeVerifier)
        return try await completeSignIn("client.sign_in.magic_link.verify", body: body, host: host)
    }

    /// For an email opened on another device: the person types the six-digit
    /// code from that email where they asked for the link, and is signed in
    /// there. Throws `magic_link_not_started` (status 0, nothing is sent;
    /// `FoxLoginErrorCode.magicLinkNotStarted`) when this client did not ask
    /// for a link or asked more than 15 minutes ago, `invalid_code` for a
    /// wrong code and `too_many_wrong_codes` after too many of them (wait
    /// `retryAfter` seconds; the link itself keeps working). Resolves like
    /// `signIn`.
    @discardableResult
    public func signInWithMagicLinkCode(email: String, code: String) async throws -> SignInResult {
        guard let verifier = try await storedMagicVerifier() else {
            throw FoxLoginError(
                status: 0,
                code: FoxLoginErrorCode.magicLinkNotStarted,
                message: "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link."
            )
        }
        let result = try await signInWithMagicLinkCode(email: email, code: code, codeVerifier: verifier)
        await forgetMagicVerifier()
        return result
    }

    /// `signInWithMagicLinkCode(email:code:)` with a verifier your code kept:
    /// the one whose challenge was given to
    /// `sendMagicLink(email:redirectURI:codeChallenge:)`.
    @discardableResult
    @_disfavoredOverload
    public func signInWithMagicLinkCode(email: String, code: String, codeVerifier: String) async throws -> SignInResult {
        let host = try await hostForEmail(email)
        let body = MagicLinkCodeRequest(email: email, code: code, codeVerifier: codeVerifier)
        return try await completeSignIn("client.sign_in.magic_link.code", body: body, host: host)
    }

    /// Reads the URL an emailed sign-in link opened and signs in with its
    /// `fox_magic` token at the host of its `fox_region`, like
    /// `signInWithMagicLink(token:region:)`. Returns `nil` when `url` carries
    /// no `fox_magic` (a social return is
    /// `handleSocialRedirect(_:expectedState:)` of `FoxLoginSocial`).
    /// Resolves like `signIn`.
    public func handleMagicLinkRedirect(_ url: URL) async throws -> SignInResult? {
        guard let link = magicLinkOf(url) else { return nil }
        return try await signInWithMagicLink(token: link.token, region: link.region)
    }

    /// `handleMagicLinkRedirect(_:)` with a verifier your code kept: the one
    /// whose challenge was given to
    /// `sendMagicLink(email:redirectURI:codeChallenge:)`.
    @_disfavoredOverload
    public func handleMagicLinkRedirect(_ url: URL, codeVerifier: String) async throws -> SignInResult? {
        guard let link = magicLinkOf(url) else { return nil }
        return try await signInWithMagicLink(token: link.token, region: link.region, codeVerifier: codeVerifier)
    }

    // MARK: - The stored verifier

    /// The live verifier; `nil` when there is none (missing, malformed or expired).
    private func storedMagicVerifier() async throws -> String? {
        guard let raw = try await storedMagicLink(),
              let kept = try? decoder.decode(StoredMagicVerifier.self, from: Data(raw.utf8)),
              !kept.v.isEmpty, StoredMagicVerifier.now() - kept.at < StoredMagicVerifier.lifeMillis
        else { return nil }
        return kept.v
    }

    /// The live verifier, or a new one, stored with the time of this request.
    /// Requests made at the same time share it.
    private func startMagicVerifier() async throws -> String {
        if let magicLinkStart { return try await magicLinkStart.value }
        let task = Task { () async throws -> String in
            defer { magicLinkStart = nil }
            let verifier = try await storedMagicVerifier() ?? Self.createPkce().verifier
            let kept = try encoder.encode(StoredMagicVerifier(v: verifier, at: StoredMagicVerifier.now()))
            try await storeMagicLink(String(decoding: kept, as: UTF8.self))
            return verifier
        }
        magicLinkStart = task
        return try await task.value
    }

    /// After a sign-in. A storage error is ignored: the sign-in is done, and
    /// the verifier is of no use for a used link.
    private func forgetMagicVerifier() async {
        try? await storeMagicLink(nil)
    }
}

/// The `fox_magic` token and `fox_region` of a sign-in link URL, or `nil`.
func magicLinkOf(_ url: URL) -> (token: String, region: String?)? {
    var query: [String: String] = [:]
    for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] where query[item.name] == nil {
        query[item.name] = item.value ?? ""
    }
    guard let token = query["fox_magic"], !token.isEmpty else { return nil }
    return (token, query["fox_region"].flatMap { $0.isEmpty ? nil : $0 })
}

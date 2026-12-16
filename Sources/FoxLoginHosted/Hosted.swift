import Foundation
import Crypto
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Hosted pages (the sign-in pages Fox Login serves) with PKCE: product `FoxLoginHosted`.
// Linked only when imported; it is the only frontend part that needs swift-crypto (SHA-256).

/// A PKCE pair for the hosted pages: put `challenge` in the URL, keep
/// `verifier` secret until `exchangeHostedCode`.
public struct Pkce: Sendable, Equatable, CustomStringConvertible {
    public let verifier: String
    public let challenge: String

    public init(verifier: String, challenge: String) {
        self.verifier = verifier
        self.challenge = challenge
    }

    public var description: String { "Pkce(challenge: \(challenge))" }
}

/// The hosted pages `hostedSignInURL(…)` can open.
public let hostedPages = ["sign-in", "sign-up", "reset-password"]

struct HostedTokenRequest: Encodable {
    let code: String
    let codeVerifier: String
    let redirectURI: String
    enum CodingKeys: String, CodingKey {
        case code
        case codeVerifier = "code_verifier"
        case redirectURI = "redirect_uri"
    }
}

extension FoxLoginFrontend {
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
        guard let sessionId = currentSessionId, !sessionId.isEmpty else { return nil }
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
}

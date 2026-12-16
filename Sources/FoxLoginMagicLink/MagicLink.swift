import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Sign-in links emailed to the user: product `FoxLoginMagicLink`. Linked only when
// imported (`import FoxLoginMagicLink`, or `import FoxLogin`).

struct MagicLinkRequest: Encodable {
    let email: String
    let redirectURI: String
    enum CodingKeys: String, CodingKey {
        case email
        case redirectURI = "redirect_uri"
    }
}

extension FoxLoginFrontend {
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

    /// Reads the URL an emailed sign-in link opened and signs in with its
    /// `fox_magic` token at the host of its `fox_region`. Returns `nil` when
    /// `url` carries no `fox_magic` (a social return is
    /// `handleSocialRedirect(_:expectedState:)` of `FoxLoginSocial`). Resolves
    /// like `signIn`.
    public func handleMagicLinkRedirect(_ url: URL) async throws -> SignInResult? {
        guard let link = magicLinkOf(url) else { return nil }
        return try await signInWithMagicLink(token: link.token, region: link.region)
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

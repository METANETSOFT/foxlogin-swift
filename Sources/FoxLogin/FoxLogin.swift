import Foundation
@_exported import FoxLoginFrontend
@_exported import FoxLoginHosted
@_exported import FoxLoginInvitations
@_exported import FoxLoginMagicLink
@_exported import FoxLoginMfa
@_exported import FoxLoginPasskeys
@_exported import FoxLoginSms
@_exported import FoxLoginSocial

// The all-in-one product `FoxLogin`: the frontend core with every feature, as in earlier
// versions. Apps that want only some features import `FoxLoginFrontend` and the feature
// products they use (`FoxLoginSocial`, `FoxLoginPasskeys`, ...); the others are not linked.
// Server code imports `FoxLoginServer`.

/// The end-user client with every feature: the earlier name of `FoxLoginFrontend`.
/// With `import FoxLogin` it has all the methods of the feature products.
public typealias FoxLoginClient = FoxLoginFrontend

extension FoxLoginFrontend {
    /// Reads the URL a social sign-in or an emailed sign-in link returned to
    /// and finishes what it can: a `fox_code` is exchanged and a `fox_magic`
    /// link signs in (`.completed`); a new social user needs the country
    /// (`.countryRequired`) or profile fields (`.profileRequired`). A
    /// `fox_error` throws `FoxLoginError` with that code and the message
    /// "The sign-in did not finish (…)." (`retryable` is false for
    /// `access_denied` and `email_not_verified`). Returns `nil` when `url` is
    /// not a Fox Login return. `expectedState` is checked like in
    /// `parseGoogleRedirect(_:expectedState:)`. A sign-in link needs the
    /// client that asked for it, or one with the same storage; elsewhere it
    /// throws `link_other_browser` (`FoxLoginErrorCode.linkOtherBrowser`),
    /// nobody is signed in and the link stays usable.
    ///
    /// `handleSocialRedirect` (`FoxLoginSocial`) and `handleMagicLinkRedirect`
    /// (`FoxLoginMagicLink`) each read one kind.
    public func handleRedirect(_ url: URL, expectedState: String? = nil) async throws -> RedirectResult? {
        guard let redirect = try parseGoogleRedirect(url, expectedState: expectedState) else { return nil }
        if case .magicLink(let token, let region) = redirect {
            return .completed(try await signInWithMagicLink(token: token, region: region))
        }
        return try await finishSocialRedirect(redirect)
    }
}

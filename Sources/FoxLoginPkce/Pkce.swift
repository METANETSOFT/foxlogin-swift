import Foundation
import Crypto
import FoxLoginFrontend

// PKCE (S256), for the hosted pages and for sign-in links. Not a product of its own:
// `FoxLoginHosted` and `FoxLoginMagicLink` export it. It keeps swift-crypto out of the core.

/// A PKCE pair for the hosted pages, and for sign-in links whose verifier your
/// code keeps itself: send `challenge`, keep `verifier` secret until the return
/// (`exchangeHostedCode`, `handleMagicLinkRedirect(_:codeVerifier:)`).
public struct Pkce: Sendable, Equatable, CustomStringConvertible {
    public let verifier: String
    public let challenge: String

    public init(verifier: String, challenge: String) {
        self.verifier = verifier
        self.challenge = challenge
    }

    public var description: String { "Pkce(challenge: \(challenge))" }
}

extension FoxLoginFrontend {
    /// A fresh PKCE pair (S256): 32 random bytes as the base64url verifier,
    /// its SHA-256 as the challenge.
    public nonisolated static func createPkce() -> Pkce {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &generator) }
        let verifier = base64URL(Data(bytes))
        return Pkce(verifier: verifier, challenge: pkceChallenge(of: verifier))
    }

    /// The S256 challenge of a verifier: the base64url SHA-256 of its text.
    package nonisolated static func pkceChallenge(of verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    private nonisolated static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

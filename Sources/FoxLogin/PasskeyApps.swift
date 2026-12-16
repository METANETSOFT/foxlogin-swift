import Foundation

#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

// Passkeys in iPhone, iPad and Mac apps.
//
// The app must be allowed first: in the dashboard (Login settings › Passkeys › In Android and
// Apple apps) add the app's Team ID and bundle ID (`passkeys.apple_apps` of
// `PATCH /v1/applications/{app_id}`), publish the
// `https://<rp_id>/.well-known/apple-app-site-association` that
// `GET /v1/applications/{app_id}/passkeys/app-links` gives (`webcredentials.apps`), and add the
// associated domain `webcredentials:<rp_id>` to the app's entitlements. Apple signs with the
// origin `https://<rp_id>`, so that origin must be one of `passkeys.origins`.

extension PasskeyChallenge {
    /// The inner `publicKey` options (WebAuthn's `PublicKeyCredentialCreationOptions` or
    /// `PublicKeyCredentialRequestOptions` in JSON form); `options` itself when it has none.
    public var publicKey: [String: JSONValue] {
        if case .object(let inner)? = options["publicKey"] { return inner }
        return options
    }

    /// `publicKey` as a JSON string, for native passkey APIs that take the options as JSON.
    public var requestJson: String {
        let data = (try? JSONEncoder().encode(publicKey)) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    /// The relying-party ID (the passkey domain): `rp.id` of a registration, `rpId` of a sign-in.
    public var relyingPartyID: String? {
        if case .object(let rp)? = publicKey["rp"], let id = rp["id"]?.stringValue { return id }
        return publicKey["rpId"]?.stringValue
    }

    /// The challenge bytes.
    public var challengeData: Data? { publicKey["challenge"]?.stringValue.flatMap(PasskeyBase64URL.decode) }

    /// The user handle of a registration (`user.id`).
    public var userID: Data? {
        guard case .object(let user)? = publicKey["user"] else { return nil }
        return user["id"]?.stringValue.flatMap(PasskeyBase64URL.decode)
    }

    /// The user name of a registration (`user.name`).
    public var userName: String? {
        guard case .object(let user)? = publicKey["user"] else { return nil }
        return user["name"]?.stringValue
    }

    /// The credential IDs a sign-in accepts (`allowCredentials`); empty means any passkey of the
    /// domain.
    public var allowedCredentialIDs: [Data] { Self.credentialIDs(publicKey["allowCredentials"]) }

    /// The credential IDs a registration must not create again (`excludeCredentials`).
    public var excludedCredentialIDs: [Data] { Self.credentialIDs(publicKey["excludeCredentials"]) }

    /// `userVerification` (`required`, `preferred` or `discouraged`), where the options give it.
    public var userVerification: String? {
        if let uv = publicKey["userVerification"]?.stringValue { return uv }
        if case .object(let sel)? = publicKey["authenticatorSelection"] { return sel["userVerification"]?.stringValue }
        return nil
    }

    private static func credentialIDs(_ value: JSONValue?) -> [Data] {
        guard case .array(let list)? = value else { return [] }
        return list.compactMap { item -> Data? in
            guard case .object(let d) = item else { return nil }
            return d["id"]?.stringValue.flatMap(PasskeyBase64URL.decode)
        }
    }
}

/// The credential JSON `finishPasskeyRegistration`, `finishPasskeySignIn` and `finishPasskeyMfa`
/// take, built from the raw values a native passkey API returns.
public enum PasskeyCredential {
    /// A new passkey (`ASAuthorizationPlatformPublicKeyCredentialRegistration`).
    public static func registration(credentialID: Data, attestationObject: Data, clientDataJSON: Data) -> [String: JSONValue] {
        let id = PasskeyBase64URL.encode(credentialID)
        return [
            "id": .string(id),
            "rawId": .string(id),
            "type": "public-key",
            "response": [
                "attestationObject": .string(PasskeyBase64URL.encode(attestationObject)),
                "clientDataJSON": .string(PasskeyBase64URL.encode(clientDataJSON)),
            ],
            "clientExtensionResults": [:],
        ]
    }

    /// A sign-in with a passkey (`ASAuthorizationPlatformPublicKeyCredentialAssertion`).
    public static func assertion(
        credentialID: Data, authenticatorData: Data, clientDataJSON: Data, signature: Data, userHandle: Data?
    ) -> [String: JSONValue] {
        let id = PasskeyBase64URL.encode(credentialID)
        var response: [String: JSONValue] = [
            "authenticatorData": .string(PasskeyBase64URL.encode(authenticatorData)),
            "clientDataJSON": .string(PasskeyBase64URL.encode(clientDataJSON)),
            "signature": .string(PasskeyBase64URL.encode(signature)),
        ]
        if let userHandle = userHandle { response["userHandle"] = .string(PasskeyBase64URL.encode(userHandle)) }
        return [
            "id": .string(id),
            "rawId": .string(id),
            "type": "public-key",
            "response": .object(response),
            "clientExtensionResults": [:],
        ]
    }
}

/// base64url without padding, as WebAuthn's JSON form uses.
enum PasskeyBase64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ text: String) -> Data? {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s.append("=") }
        return Data(base64Encoded: s)
    }
}

#if canImport(AuthenticationServices)
@available(iOS 15.0, macOS 12.0, *)
extension PasskeyChallenge {
    /// The request for `ASAuthorizationController` that creates a passkey for this challenge
    /// (from `startPasskeyRegistration`). `nil` when the options lack the domain, the challenge
    /// or the user.
    public func registrationRequest() -> ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest? {
        guard let rpID = relyingPartyID, let challenge = challengeData, let userID = userID else { return nil }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        let request = provider.createCredentialRegistrationRequest(challenge: challenge, name: userName ?? "", userID: userID)
        if let uv = userVerification {
            request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: uv)
        }
        if #available(iOS 17.4, macOS 14.4, *) {
            request.excludedCredentials = excludedCredentialIDs.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }
        return request
    }

    /// The request for `ASAuthorizationController` that signs in with a passkey for this challenge
    /// (from `startPasskeySignIn` or `startPasskeyMfa`). `nil` when the options lack the domain or
    /// the challenge.
    public func assertionRequest() -> ASAuthorizationPlatformPublicKeyCredentialAssertionRequest? {
        guard let rpID = relyingPartyID, let challenge = challengeData else { return nil }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        request.allowedCredentials = allowedCredentialIDs.map {
            ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
        }
        if let uv = userVerification {
            request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: uv)
        }
        return request
    }
}

@available(iOS 15.0, macOS 12.0, *)
extension PasskeyCredential {
    /// The credential JSON of a passkey `ASAuthorizationController` created. `nil` without an
    /// attestation object.
    public static func from(_ registration: ASAuthorizationPlatformPublicKeyCredentialRegistration) -> [String: JSONValue]? {
        let attestation: Data? = registration.rawAttestationObject
        guard let attestationObject = attestation else { return nil }
        return Self.registration(
            credentialID: registration.credentialID,
            attestationObject: attestationObject,
            clientDataJSON: registration.rawClientDataJSON
        )
    }

    /// The credential JSON of a passkey sign-in `ASAuthorizationController` completed. `nil`
    /// without authenticator data or a signature.
    public static func from(_ assertion: ASAuthorizationPlatformPublicKeyCredentialAssertion) -> [String: JSONValue]? {
        let authenticatorData: Data? = assertion.rawAuthenticatorData
        let signature: Data? = assertion.signature
        let userHandle: Data? = assertion.userID
        guard let auth = authenticatorData, let sig = signature else { return nil }
        return Self.assertion(
            credentialID: assertion.credentialID,
            authenticatorData: auth,
            clientDataJSON: assertion.rawClientDataJSON,
            signature: sig,
            userHandle: userHandle
        )
    }
}
#endif

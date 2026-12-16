import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Invitations (an emailed `fit_…` link): product `FoxLoginInvitations`. Linked only
// when imported.

/// What an invitation token (`fox_invitation` in the emailed link) stands
/// for, from `lookupInvitation(token:)`.
public struct InvitationInfo: Decodable, Sendable, Equatable {
    public struct Application: Decodable, Sendable, Equatable {
        public let id: String
        public let name: String
    }

    /// `allowed`: password sign-in is on. `required`: the account needs a password.
    public struct PasswordRule: Decodable, Sendable, Equatable {
        public let allowed: Bool
        public let required: Bool
    }

    /// `pending`.
    public let status: String
    public let application: Application
    public let email: String
    public let country: String?
    public let name: String?
    /// Profile values the invitation already sets.
    public let profile: [String: JSONValue]
    public let inviterName: String?
    /// Labels the user will get; a value is a string or a list of strings.
    public let labels: [String: JSONValue]
    public let redirectURL: String?
    public let expiresAt: String?
    public let password: PasswordRule
    /// The application's user fields.
    public let userFields: AppConfig.UserFields?

    enum CodingKeys: String, CodingKey {
        case status
        case application
        case email
        case country
        case name
        case profile
        case inviterName = "inviter_name"
        case labels
        case redirectURL = "redirect_url"
        case expiresAt = "expires_at"
        case password
        case userFields = "user_fields"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? ""
        application = try c.decode(Application.self, forKey: .application)
        email = try c.decode(String.self, forKey: .email)
        country = try c.decodeIfPresent(String.self, forKey: .country)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        profile = try c.decodeIfPresent([String: JSONValue].self, forKey: .profile) ?? [:]
        inviterName = try c.decodeIfPresent(String.self, forKey: .inviterName)
        labels = try c.decodeIfPresent([String: JSONValue].self, forKey: .labels) ?? [:]
        redirectURL = try c.decodeIfPresent(String.self, forKey: .redirectURL)
        expiresAt = try c.decodeIfPresent(String.self, forKey: .expiresAt)
        password = try c.decodeIfPresent(PasswordRule.self, forKey: .password) ?? PasswordRule(allowed: false, required: false)
        userFields = try c.decodeIfPresent(AppConfig.UserFields.self, forKey: .userFields)
    }
}

struct AcceptInvitationRequest: Encodable {
    let token: String
    let password: String?
    let name: String?
    let profile: [String: JSONValue]?
}

extension FoxLoginFrontend {
    /// What an invitation token (`fox_invitation` in the emailed link)
    /// stands for. Changes nothing. Sent to the region in the `fit_…`
    /// token, following one `wrong_region` answer.
    public func lookupInvitation(token: String) async throws -> InvitationInfo {
        let host = await hostOfToken(token, prefix: "fit")
        let data: Data
        do {
            data = try await send("client.invitations.lookup", body: TokenRequest(token: token), host: host)
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            data = try await send("client.invitations.lookup", body: TokenRequest(token: token), host: other)
        }
        return try decoder.decode(InvitationInfo.self, from: data)
    }

    /// Accepts an invitation: creates the invited account and signs it in.
    /// `password` is needed when the lookup says `password.required`; `name`
    /// and `profile` carry the fields the invitation did not set. Resolves
    /// like `signIn`.
    @discardableResult
    public func acceptInvitation(
        token: String,
        password: String? = nil,
        name: String? = nil,
        profile: [String: JSONValue]? = nil
    ) async throws -> SignInResult {
        try Self.checkProfilePhone(profile)
        let body = AcceptInvitationRequest(token: token, password: password, name: name, profile: profile)
        let host = await hostOfToken(token, prefix: "fit")
        do {
            return try await completeSignIn("client.invitations.accept", body: body, host: host)
        } catch let error as FoxLoginError {
            guard let other = wrongRegionHost(error) else { throw error }
            return try await completeSignIn("client.invitations.accept", body: body, host: other)
        }
    }
}

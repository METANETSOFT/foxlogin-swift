import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// SMS sign-in (a texted code instead of a password): product `FoxLoginSms`. Linked only
// when imported. The SMS second factor is in `FoxLoginMfa`.

struct SmsVerifyRequest: Encodable {
    let phone: String
    let code: String
}

extension FoxLoginFrontend {
    /// SMS sign-in, step 1: sends a 6-digit code to the user with this phone
    /// number (international format, e.g. `"+905321234567"`). Always
    /// resolves, also when no account has the number. Needs SMS sign-in
    /// turned on for the application. A number that is not international
    /// throws `invalid_field` (`details["field"]` `"phone"`) before anything
    /// is sent.
    public func sendSmsCode(phone: String) async throws {
        guard let normalized = normalizePhone(phone) else { throw Self.invalidPhoneError() }
        let host = try await hostForPhone(normalized)
        _ = try await send("client.sign_in.sms", body: PhoneRequest(phone: normalized), host: host)
    }

    /// SMS sign-in, step 2: the code from the SMS signs the user in.
    /// Resolves to `.signedIn`, `.mfaRequired` or `.mfaSetupRequired`, like
    /// `signIn`.
    @discardableResult
    public func signInWithSms(phone: String, code: String) async throws -> SignInResult {
        let normalized = normalizePhone(phone) ?? phone
        let host = try await hostForPhone(normalized)
        return try await completeSignIn("client.sign_in.sms.verify", body: SmsVerifyRequest(phone: normalized, code: code), host: host)
    }
}

import Foundation
import FoxLoginFrontend

/// The cookie ``FoxRequestAuth`` reads the access token from when a request has no
/// `Authorization: Bearer` header.
public let foxLoginDefaultCookie = "foxlogin_token"

/// Reads and verifies the Fox Login access token of an incoming request, for any server
/// framework: the core of the `FoxLoginVapor` middleware, usable on its own (Hummingbird, ...).
///
/// ```swift
/// let auth = FoxRequestAuth(applicationId: "app_123")
/// let claims = try await auth.authenticate(authorization: authHeader, cookie: cookieHeader)
/// ```
///
/// The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie. A
/// missing token throws ``FoxLoginError`` `401 signed_out`; a bad one the verifier's error (`401
/// invalid_token`, `wrong_application`, `403 requirements_pending`); a key set that cannot be
/// read is `503`.
public struct FoxRequestAuth: Sendable {
    /// The application whose tokens are accepted (the `app` claim).
    public let applicationId: String
    /// The cookie to read the token from without an `Authorization` header; `nil` reads the
    /// header only.
    public let cookieName: String?
    public let verifier: FoxTokenVerifier
    let keys: [String: FoxVerificationKey]?
    let jwksURLs: [String]?
    let issuer: String?
    let algorithm: String?

    /// - Parameters:
    ///   - applicationId: tokens of other applications are refused (`wrong_application`).
    ///   - verifier: verifies tokens and caches the key sets; share one per process.
    ///   - cookieName: default ``foxLoginDefaultCookie``; `nil` for the header only.
    ///   - keys, jwksURLs, issuer, algorithm: passed to ``FoxTokenVerifier/verify(_:applicationId:jwksURLs:keys:issuer:algorithm:)``.
    public init(
        applicationId: String,
        verifier: FoxTokenVerifier = FoxTokenVerifier(),
        cookieName: String? = foxLoginDefaultCookie,
        keys: [String: FoxVerificationKey]? = nil,
        jwksURLs: [String]? = nil,
        issuer: String? = nil,
        algorithm: String? = nil
    ) {
        self.applicationId = applicationId
        self.verifier = verifier
        self.cookieName = cookieName
        self.keys = keys
        self.jwksURLs = jwksURLs
        self.issuer = issuer
        self.algorithm = algorithm
    }

    /// The access token of a request, from its `Authorization` and `Cookie` header values: the
    /// bearer token first, then the cookie.
    public func token(authorization: String?, cookie: String?) -> String? {
        if let bearer = Self.bearer(authorization) { return bearer }
        guard let cookie, let cookieName else { return nil }
        return Self.cookie(cookie, named: cookieName)
    }

    /// The verified claims of a request's token, or throws ``FoxLoginError`` with the status to
    /// answer with (see the type's description).
    public func authenticate(authorization: String?, cookie: String?) async throws -> FoxSessionClaims {
        guard let token = token(authorization: authorization, cookie: cookie) else {
            throw FoxLoginError(status: 401, code: "signed_out", message: "Sign in first.")
        }
        do {
            return try await verifier.verify(
                token, applicationId: applicationId, jwksURLs: jwksURLs, keys: keys, issuer: issuer, algorithm: algorithm)
        } catch let error as FoxLoginError where error.status != 401 && error.status != 403 {
            // The key set could not be read: not the user's fault.
            throw FoxLoginError(status: 503, code: error.code, message: error.message, retryable: true, details: error.details)
        } catch let error as FoxLoginError {
            throw error
        } catch {
            throw FoxLoginError(status: 401, code: "invalid_token", message: "Invalid token.")
        }
    }

    /// `403 forbidden`: the claims lack the role.
    public static func forbidden(role: String) -> FoxLoginError {
        FoxLoginError(status: 403, code: "forbidden", message: "This needs the \"\(role)\" role.")
    }

    /// The JSON body of an error answer, in the shape of Fox Login's own errors:
    /// `{"error": {"code": …, "message": …}}`.
    public static func errorBody(_ error: FoxLoginError) -> Data {
        let body: [String: [String: String]] = ["error": ["code": error.code, "message": error.message]]
        return (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data()
    }

    static func bearer(_ header: String?) -> String? {
        guard let header = header?.trimmingCharacters(in: .whitespaces) else { return nil }
        let parts = header.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count == 2, parts[0].lowercased() == "bearer" else { return nil }
        let token = parts[1].trimmingCharacters(in: .whitespaces)
        var body = Substring(token)
        while body.hasSuffix("=") { body = body.dropLast() }
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/")
        guard !body.isEmpty, body.allSatisfy({ allowed.contains($0) }) else { return nil }
        return token
    }

    static func cookie(_ header: String, named name: String) -> String? {
        for part in header.split(separator: ";") {
            guard let eq = part.firstIndex(of: "=") else { continue }
            guard part[..<eq].trimmingCharacters(in: .whitespaces) == name else { continue }
            var value = part[part.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") { value = String(value.dropFirst().dropLast()) }
            guard let decoded = value.removingPercentEncoding, !decoded.isEmpty else { return nil }
            return decoded
        }
        return nil
    }
}

extension FoxSessionClaims {
    /// Whether the claims carry `role` in their `roles` or `role` label (a string or a list of
    /// strings). Labels are set by your backend with the Management API; users cannot pick them.
    public func hasRole(_ role: String) -> Bool {
        for key in ["roles", "role"] {
            switch labels[key] {
            case .string(let value)?: if value == role { return true }
            case .array(let values)?: if values.contains(.string(role)) { return true }
            default: break
            }
        }
        return false
    }
}

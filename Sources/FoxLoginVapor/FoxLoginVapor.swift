import FoxLoginFrontend
import FoxLoginServer
import Vapor

// FoxLoginVapor (product `FoxLoginVapor`): Vapor 4 middleware that verifies the Fox Login
// access token. A separate product, so an app that does not import it does not build Vapor.
//
//   let auth = FoxRequestAuth(applicationId: "app_123")
//   let api = app.grouped(FoxAuthMiddleware(auth))
//   api.get("me") { req in try req.foxUser().sub }
//   api.grouped(FoxRoleMiddleware("admin")).get("admin") { _ in "hi" }
//
// The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
// Without a valid token the answer is 401 with `{"error": {"code", "message"}}`; without the
// role, 403 (`forbidden`).

private struct FoxClaimsKey: StorageKey {
    typealias Value = FoxSessionClaims
}

extension Request {
    /// The verified claims set by ``FoxAuthMiddleware``, or `nil` (signed out, or no middleware).
    public var foxUserIfSignedIn: FoxSessionClaims? {
        storage[FoxClaimsKey.self]
    }

    /// The verified claims set by ``FoxAuthMiddleware``; throws ``FoxAuthError`` (401, rendered
    /// by Vapor's `ErrorMiddleware`) without them. Behind a required ``FoxAuthMiddleware`` it
    /// never throws.
    public func foxUser() throws -> FoxSessionClaims {
        guard let claims = storage[FoxClaimsKey.self] else {
            throw FoxAuthError(FoxLoginError(status: 401, code: "signed_out", message: "Sign in first."))
        }
        return claims
    }
}

/// A ``FoxLoginError`` as a Vapor answer: its status and `{"error": {"code", "message"}}`.
public struct FoxAuthError: Error, AbortError, Sendable {
    public let error: FoxLoginError

    public init(_ error: FoxLoginError) {
        self.error = error
    }

    public var status: HTTPResponseStatus { .init(statusCode: (400..<600).contains(error.status) ? error.status : 500) }
    public var reason: String { error.message }

    /// The answer, in the shape of Fox Login's own errors.
    public var response: Response {
        var headers = HTTPHeaders()
        headers.contentType = .json
        return Response(status: status, headers: headers, body: .init(data: FoxRequestAuth.errorBody(error)))
    }
}

/// Verifies the request's token: answers 401 without a valid token (or, `optional`, goes on
/// signed out), else keeps the claims for `req.foxUser()` and goes on.
public struct FoxAuthMiddleware: AsyncMiddleware {
    public let auth: FoxRequestAuth
    public let optional: Bool

    public init(_ auth: FoxRequestAuth, optional: Bool = false) {
        self.auth = auth
        self.optional = optional
    }

    public func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        do {
            request.storage[FoxClaimsKey.self] = try await auth.authenticate(
                authorization: request.headers.first(name: .authorization),
                cookie: request.headers.first(name: .cookie))
        } catch let error as FoxLoginError {
            if !optional || (error.status != 401 && error.status != 403) {
                return FoxAuthError(error).response
            }
        }
        return try await next.respond(to: request)
    }
}

/// Put after ``FoxAuthMiddleware``: answers 401 without verified claims and 403 (`forbidden`)
/// unless they have `role` (``FoxSessionClaims/hasRole(_:)``: the `roles` or `role` label).
public struct FoxRoleMiddleware: AsyncMiddleware {
    public let role: String

    public init(_ role: String) {
        self.role = role
    }

    public func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        guard let claims = request.foxUserIfSignedIn else {
            return FoxAuthError(FoxLoginError(status: 401, code: "signed_out", message: "Sign in first.")).response
        }
        guard claims.hasRole(role) else {
            return FoxAuthError(FoxRequestAuth.forbidden(role: role)).response
        }
        return try await next.respond(to: request)
    }
}

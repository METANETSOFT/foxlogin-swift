import Crypto
import Foundation
import FoxLoginFrontend
import FoxLoginServer
import FoxLoginVapor
import XCTVapor

/// FoxAuthMiddleware and FoxRoleMiddleware on an in-memory Vapor application.
final class VaporMiddlewareTests: XCTestCase {
    private let key = Curve25519.Signing.PrivateKey()

    private static func b64(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private func token(app: String = "app_1", labels: [String: Any] = [:]) throws -> String {
        let now = Int(Date().timeIntervalSince1970)
        let header: [String: Any] = ["alg": "EdDSA", "typ": "JWT", "kid": "k1"]
        let claims: [String: Any] = [
            "iss": foxLoginIssuer, "sub": "usr_eu_1", "rgn": "EU", "app": app, "sid": "ses_1",
            "labels": labels, "iat": now, "exp": now + 600,
        ]
        let input = "\(Self.b64(try JSONSerialization.data(withJSONObject: header))).\(Self.b64(try JSONSerialization.data(withJSONObject: claims)))"
        return "\(input).\(Self.b64(try key.signature(for: Data(input.utf8))))"
    }

    private func withApp(_ body: (Application) async throws -> Void) async throws {
        let app = try await Application.make(.testing)
        do {
            let auth = FoxRequestAuth(applicationId: "app_1", keys: ["k1": try .ed25519(key.publicKey.rawRepresentation)])
            let api = app.grouped(FoxAuthMiddleware(auth))
            api.get("me") { req in try req.foxUser().sub }
            api.grouped(FoxRoleMiddleware("admin")).get("admin") { _ in "admin" }
            app.grouped(FoxAuthMiddleware(auth, optional: true)).get("maybe") { req in req.foxUserIfSignedIn?.sub ?? "guest" }
            try await body(app)
        } catch {
            try await app.asyncShutdown()
            throw error
        }
        try await app.asyncShutdown()
    }

    private func errorCode(_ res: XCTHTTPResponse) -> String? {
        let json = try? JSONSerialization.jsonObject(with: Data(buffer: res.body)) as? [String: [String: String]]
        return json?["error"]?["code"]
    }

    func testAValidTokenReachesTheRoute() async throws {
        let t = try token()
        try await withApp { app in
            try await app.test(.GET, "me", beforeRequest: { $0.headers.bearerAuthorization = .init(token: t) }) { res async in
                XCTAssertEqual(res.status, .ok)
                XCTAssertEqual(res.body.string, "usr_eu_1")
            }
            try await app.test(.GET, "me", beforeRequest: { $0.headers.replaceOrAdd(name: .cookie, value: "foxlogin_token=\(t)") }) { res async in
                XCTAssertEqual(res.status, .ok)
            }
        }
    }

    func testAMissingOrInvalidTokenIs401() async throws {
        let other = try token(app: "app_2")
        try await withApp { app in
            try await app.test(.GET, "me") { res async in
                XCTAssertEqual(res.status, .unauthorized)
                XCTAssertEqual(self.errorCode(res), "signed_out")
            }
            try await app.test(.GET, "me", beforeRequest: { $0.headers.bearerAuthorization = .init(token: "x.y.z") }) { res async in
                XCTAssertEqual(res.status, .unauthorized)
                XCTAssertEqual(self.errorCode(res), "invalid_token")
            }
            try await app.test(.GET, "me", beforeRequest: { $0.headers.bearerAuthorization = .init(token: other) }) { res async in
                XCTAssertEqual(res.status, .unauthorized)
                XCTAssertEqual(self.errorCode(res), "wrong_application")
            }
        }
    }

    func testTheRoleIs403Without() async throws {
        let staff = try token(labels: ["roles": ["staff"]])
        let admin = try token(labels: ["roles": ["staff", "admin"]])
        try await withApp { app in
            try await app.test(.GET, "admin", beforeRequest: { $0.headers.bearerAuthorization = .init(token: staff) }) { res async in
                XCTAssertEqual(res.status, .forbidden)
                XCTAssertEqual(self.errorCode(res), "forbidden")
            }
            try await app.test(.GET, "admin", beforeRequest: { $0.headers.bearerAuthorization = .init(token: admin) }) { res async in
                XCTAssertEqual(res.status, .ok)
            }
            try await app.test(.GET, "admin") { res async in
                XCTAssertEqual(res.status, .unauthorized)
            }
        }
    }

    func testOptionalGoesOnSignedOut() async throws {
        let t = try token()
        try await withApp { app in
            try await app.test(.GET, "maybe") { res async in XCTAssertEqual(res.body.string, "guest") }
            try await app.test(.GET, "maybe", beforeRequest: { $0.headers.bearerAuthorization = .init(token: "bad") }) { res async in
                XCTAssertEqual(res.body.string, "guest")
            }
            try await app.test(.GET, "maybe", beforeRequest: { $0.headers.bearerAuthorization = .init(token: t) }) { res async in
                XCTAssertEqual(res.body.string, "usr_eu_1")
            }
        }
    }
}

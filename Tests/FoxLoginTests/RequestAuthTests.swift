import Crypto
import Foundation
import FoxLoginFrontend
import FoxLoginServer
import XCTest

/// FoxRequestAuth: a request's token (bearer header, then cookie), verification and roles.
final class RequestAuthTests: XCTestCase {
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

    private func auth(cookieName: String? = foxLoginDefaultCookie) throws -> FoxRequestAuth {
        FoxRequestAuth(applicationId: "app_1", cookieName: cookieName, keys: ["k1": try .ed25519(key.publicKey.rawRepresentation)])
    }

    func testReadsTheBearerHeaderThenTheCookie() throws {
        let auth = try auth()
        XCTAssertEqual(auth.token(authorization: "Bearer a.b.c", cookie: "foxlogin_token=x.y.z"), "a.b.c")
        XCTAssertEqual(auth.token(authorization: "bearer  a.b.c ", cookie: nil), "a.b.c")
        XCTAssertEqual(auth.token(authorization: "Basic abc", cookie: "a=1; foxlogin_token=x.y%2Ez"), "x.y.z")
        XCTAssertEqual(auth.token(authorization: nil, cookie: "foxlogin_token=\"q\""), "q")
        XCTAssertNil(auth.token(authorization: "Bearer a b", cookie: nil))
        XCTAssertNil(auth.token(authorization: nil, cookie: "foxlogin_token="))
        XCTAssertNil(try self.auth(cookieName: nil).token(authorization: nil, cookie: "foxlogin_token=x.y.z"))
    }

    func testAuthenticate() async throws {
        let auth = try auth()
        let claims = try await auth.authenticate(authorization: "Bearer \(try token())", cookie: nil)
        XCTAssertEqual(claims.sub, "usr_eu_1")
        for (header, code) in [(nil, "signed_out"), ("Bearer x.y.z", "invalid_token"), ("Bearer \(try token(app: "app_2"))", "wrong_application")] {
            do {
                _ = try await auth.authenticate(authorization: header, cookie: nil)
                XCTFail("accepted \(String(describing: header))")
            } catch let error as FoxLoginError {
                XCTAssertEqual(error.status, 401)
                XCTAssertEqual(error.code, code)
            }
        }
    }

    func testHasRole() async throws {
        let auth = try auth()
        let list = try await auth.authenticate(authorization: "Bearer \(try token(labels: ["roles": ["staff", "admin"]]))", cookie: nil)
        XCTAssertTrue(list.hasRole("admin"))
        XCTAssertFalse(list.hasRole("owner"))
        let one = try await auth.authenticate(authorization: "Bearer \(try token(labels: ["role": "admin"]))", cookie: nil)
        XCTAssertTrue(one.hasRole("admin"))
        XCTAssertEqual(
            String(decoding: FoxRequestAuth.errorBody(FoxRequestAuth.forbidden(role: "admin")), as: UTF8.self),
            #"{"error":{"code":"forbidden","message":"This needs the \"admin\" role."}}"#)
    }
}

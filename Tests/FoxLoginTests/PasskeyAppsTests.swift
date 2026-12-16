import XCTest
@testable import FoxLogin

/// The server's `{"publicKey": …}` options read for native passkey APIs, and the credential JSON
/// built from their raw answer.
final class PasskeyAppsTests: XCTestCase {
    private func challenge(_ options: String) throws -> PasskeyChallenge {
        let json = #"{"passkey_token":"pkt_1","expires_in":300,"options":"# + options + "}"
        return try JSONDecoder().decode(PasskeyChallenge.self, from: Data(json.utf8))
    }

    func testRegistrationOptions() throws {
        let c = try challenge(#"{"publicKey":{"rp":{"id":"shop.example.com","name":"Shop"},"user":{"id":"dXNlcg","name":"ayse@example.com","displayName":"Ayşe"},"challenge":"Y2hhbGxlbmdl","excludeCredentials":[{"type":"public-key","id":"AQI"}],"authenticatorSelection":{"userVerification":"required"}}}"#)
        XCTAssertEqual(c.relyingPartyID, "shop.example.com")
        XCTAssertEqual(c.challengeData, Data("challenge".utf8))
        XCTAssertEqual(c.userID, Data("user".utf8))
        XCTAssertEqual(c.userName, "ayse@example.com")
        XCTAssertEqual(c.excludedCredentialIDs, [Data([1, 2])])
        XCTAssertEqual(c.userVerification, "required")
        let inner = try JSONDecoder().decode([String: JSONValue].self, from: Data(c.requestJson.utf8))
        XCTAssertEqual(inner, c.publicKey)
        XCTAssertNil(inner["publicKey"])
    }

    func testSignInOptions() throws {
        let c = try challenge(#"{"publicKey":{"rpId":"shop.example.com","challenge":"Y2g","allowCredentials":[{"type":"public-key","id":"_-8"}],"userVerification":"preferred"},"mediation":"conditional"}"#)
        XCTAssertEqual(c.relyingPartyID, "shop.example.com")
        XCTAssertEqual(c.challengeData, Data("ch".utf8))
        XCTAssertEqual(c.allowedCredentialIDs, [Data([0xFF, 0xEF])])
        XCTAssertEqual(c.userVerification, "preferred")
        XCTAssertNil(c.userID)
    }

    func testCredentialJSON() {
        let reg = PasskeyCredential.registration(credentialID: Data([0xFF, 0xEF]), attestationObject: Data([1]), clientDataJSON: Data("{}".utf8))
        XCTAssertEqual(reg["id"], "_-8")
        XCTAssertEqual(reg["rawId"], "_-8")
        XCTAssertEqual(reg["type"], "public-key")
        XCTAssertEqual(reg["response"], ["attestationObject": "AQ", "clientDataJSON": "e30"])

        let got = PasskeyCredential.assertion(credentialID: Data([1, 2]), authenticatorData: Data([3]), clientDataJSON: Data("{}".utf8), signature: Data([4]), userHandle: Data("user".utf8))
        XCTAssertEqual(got["response"], ["authenticatorData": "Aw", "clientDataJSON": "e30", "signature": "BA", "userHandle": "dXNlcg"])
        let anonymous = PasskeyCredential.assertion(credentialID: Data([1, 2]), authenticatorData: Data([3]), clientDataJSON: Data("{}".utf8), signature: Data([4]), userHandle: nil)
        if case .object(let r)? = anonymous["response"] { XCTAssertNil(r["userHandle"]) } else { XCTFail("no response") }
    }
}

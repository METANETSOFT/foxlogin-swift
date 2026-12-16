import XCTest
@testable import FoxLogin

/// Label values are a string or a list of strings, wherever labels appear.
final class LabelsTests: XCTestCase {
    private let lists = #"{"store":"kadikoy","roles":["owner","staff"],"none":[]}"#
    private let plain = #"{"store":"kadikoy"}"#

    private func userJSON(_ labels: String) -> Data {
        let json = #"{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"name":null,"country":"DE","status":"active","labels":"#
            + labels
            + #","created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}"#
        return Data(json.utf8)
    }

    private func invitationJSON(_ labels: String) -> Data {
        let json = #"{"status":"pending","application":{"id":"app_1","name":"Anka"},"email":"n@b.com","country":"TR","labels":"#
            + labels
            + #","password":{"allowed":true,"required":true}}"#
        return Data(json.utf8)
    }

    func testAListValuedLabelDecodesOnAUserAndAnInvitation() throws {
        let user = try JSONDecoder().decode(FoxUser.self, from: userJSON(lists))
        let invitation = try JSONDecoder().decode(InvitationInfo.self, from: invitationJSON(lists))

        XCTAssertEqual(user.labels["roles"], ["owner", "staff"])
        XCTAssertEqual(user.labels["store"], "kadikoy")
        XCTAssertEqual(user.labels["none"], JSONValue.array([]))
        XCTAssertEqual(invitation.labels["roles"], ["owner", "staff"])
        XCTAssertEqual(invitation.labels["store"], "kadikoy")

        XCTAssertEqual(user.labelValues("roles"), ["owner", "staff"])
        XCTAssertNil(user.label("roles"))
        XCTAssertEqual(user.label("store"), "kadikoy")
        XCTAssertEqual(user.labelValues("store"), ["kadikoy"])
        XCTAssertEqual(user.labelValues("none"), [])
        XCTAssertEqual(user.labelValues("missing"), [])

        // The stored session keeps both shapes.
        let again = try JSONDecoder().decode(FoxUser.self, from: JSONEncoder().encode(user))
        XCTAssertEqual(again, user)
    }

    func testAStringValuedLabelStillDecodes() throws {
        let user = try JSONDecoder().decode(FoxUser.self, from: userJSON(plain))
        let invitation = try JSONDecoder().decode(InvitationInfo.self, from: invitationJSON(plain))
        XCTAssertEqual(user.labels, ["store": "kadikoy"])
        XCTAssertEqual(user.label("store"), "kadikoy")
        XCTAssertEqual(invitation.labels, ["store": "kadikoy"])
    }

    func testAUserIsBuiltWithBothShapes() {
        let user = FoxUser(
            id: "usr_eu_1", region: "EU", email: "a@b.com", emailVerified: true, name: nil, country: "DE",
            status: "active", labels: ["store": "kadikoy", "roles": ["owner", "staff"]],
            createdAt: "2026-12-02T00:00:00Z", lastSignInAt: nil
        )
        XCTAssertEqual(user.labelValues("roles"), ["owner", "staff"])
        XCTAssertEqual(user.label("store"), "kadikoy")
    }
}

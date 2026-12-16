import FoxLoginFrontend
import FoxLoginSwiftUI
import XCTest

/// The auth snapshot the SwiftUI views show (the views themselves need SwiftUI).
final class SnapshotTests: XCTestCase {
    func testSnapshotOfAState() {
        XCTAssertEqual(FoxAuthSnapshot.loading.status, .loading)
        XCTAssertFalse(FoxAuthSnapshot.loading.isLoaded)
        let out = FoxAuthSnapshot(AuthState.signedOut)
        XCTAssertEqual(out, FoxAuthSnapshot(status: .signedOut, user: nil))
        XCTAssertTrue(out.isLoaded)
        XCTAssertFalse(out.isSignedIn)
        let user = FoxUser(
            id: "usr_eu_1", region: "EU", email: nil, emailVerified: false, name: nil, country: "DE",
            status: "active", labels: [:], createdAt: "2026-12-02T00:00:00Z", lastSignInAt: nil
        )
        let signedIn = FoxAuthSnapshot(AuthState.signedIn(user))
        XCTAssertEqual(signedIn.status, .signedIn)
        XCTAssertEqual(signedIn.user?.id, "usr_eu_1")
        XCTAssertTrue(signedIn.isSignedIn)
    }
}

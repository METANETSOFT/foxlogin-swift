import Foundation
import XCTest
import FoxLogin

/// fox-operations#4043: social sign-in always has state and PKCE.
final class SocialPkceTests: XCTestCase {
    private func query(_ url: URL) -> [String: String] {
        var out: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] { out[item.name] = item.value }
        return out
    }

    private func assertRefused(_ fox: FoxLoginClient, _ url: String) async {
        do {
            _ = try await fox.handleRedirect(URL(string: url)!)
            XCTFail("accepted \(url)")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_state")
        } catch {
            XCTFail("\(error)")
        }
    }

    func testOnePairAndUnstartedOrForeignReturnsAreRefused() async throws {
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x")
        await assertRefused(fox, "myapp://auth?fox_code=attacker")
        let a = query(fox.googleSignInURL(redirectURI: "myapp://auth"))
        let b = query(try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth"))
        XCTAssertEqual(a["state"], b["state"])
        XCTAssertEqual(a["code_challenge"], b["code_challenge"])
        XCTAssertEqual(a["code_challenge_method"], "S256")
        XCTAssertEqual(a["code_challenge"]?.count, 43)
        await assertRefused(fox, "myapp://auth?fox_code=attacker&state=guess")
        let own = try await fox.handleRedirect(URL(string: "myapp://auth?fox_status=country_required&fox_ticket=t&state=\(a["state"]!)")!)
        XCTAssertEqual(own, .countryRequired(ticket: "t"))
    }

    func testCodeChallengeNeedsState() throws {
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x")
        XCTAssertThrowsError(try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth", codeChallenge: "c"))
    }
}

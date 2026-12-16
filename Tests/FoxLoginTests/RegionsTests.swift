import Foundation
import XCTest
@testable import FoxLogin
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// Calls after sign-in go to the region the account lives in. Two regions
// answer; the publishable key is an EU key (the entry host is EU) and the
// account lives in TR. A TR access token is not valid at the EU host (each
// region signs with its own key), so EU answers every call made with it
// `401 invalid_token`, as the server does.

private let euRegionHost = "eu.auth.foxlogin.app"
private let trRegionHost = "tr.auth.foxlogin.app"

private func base64URL(_ json: String) -> String {
    Data(json.utf8).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func trToken(_ n: Int) -> String {
    base64URL(#"{"alg":"EdDSA","kid":"tr-v1"}"#) + "." + base64URL(#"{"sub":"usr_tr_1","rgn":"TR","n":\#(n)}"#) + ".sig"
}

private func trUserJSON(region: String = "TR", id: String = "usr_tr_1") -> String {
    #"{"id":"\#(id)","region":"\#(region)","email":"elif@example.com","email_verified":true,"name":"Elif","country":"TR","status":"active","labels":{},"created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}"#
}

private func pairJSON(_ n: Int) -> String {
    #""session_id":"ses_tr_1","access_token":"\#(trToken(n))","refresh_token":"rt\#(n)","token_type":"Bearer","expires_in":600"#
}

private struct RegionCall: Sendable {
    let host: String
    let path: String
    let signedIn: Bool
}

private actor RegionCalls {
    private(set) var all: [RegionCall] = []
    func add(_ call: RegionCall) { all.append(call) }
    func signedInHosts() -> [String] { all.filter(\.signedIn).map(\.host) }
}

/// A fake EU + TR network. With `wrongRegion` EU answers calls after
/// sign-in `409 wrong_region` instead of `401 invalid_token`.
private final class TwoRegionTransport: FoxLoginTransport, @unchecked Sendable {
    let calls = RegionCalls()
    let wrongRegion: Bool

    init(wrongRegion: Bool = false) {
        self.wrongRegion = wrongRegion
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        let path = url.path
        let host = url.host ?? ""
        let method = request.httpMethod ?? "GET"
        let signedIn = request.value(forHTTPHeaderField: "Authorization") != nil
            || path == "/v1/client/token" || path == "/v1/client/sign_out"
        await calls.add(RegionCall(host: host, path: path, signedIn: signedIn))
        let (status, body) = answer(method: method, path: path, host: host, signedIn: signedIn)
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        return (Data(body.utf8), response)
    }

    private func answer(method: String, path: String, host: String, signedIn: Bool) -> (Int, String) {
        if path == "/v1/client/app" {
            return (200, #"{"id":"app_1","name":"Demo","region":"EU","regions":{"hosts":{"EU":"https://eu.auth.foxlogin.app","TR":"https://tr.auth.foxlogin.app"},"countries":{"TR":"TR"},"default":"EU"}}"#)
        }
        if path == "/v1/client/locate" {
            return (200, #"{"region":"TR","host":"https://tr.auth.foxlogin.app"}"#)
        }
        if host == euRegionHost && signedIn {
            return wrongRegion
                ? (409, #"{"error":{"code":"wrong_region","message":"other region","region":"EU","details":{"region":"TR","host":"https://tr.auth.foxlogin.app"}}}"#)
                : (401, #"{"error":{"code":"invalid_token","message":"invalid"}}"#)
        }
        if host != trRegionHost {
            return (500, #"{"error":{"code":"unexpected_host","message":"\#(path) reached \#(host)"}}"#)
        }
        switch "\(method) \(path)" {
        case "POST /v1/client/sign_in":
            return (200, #"{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp"]}"#)
        case "POST /v1/client/sign_in/mfa":
            return (200, #"{"user":\#(trUserJSON()),\#(pairJSON(1))}"#)
        case "GET /v1/client/profile", "PATCH /v1/client/profile":
            return (200, trUserJSON())
        case "POST /v1/client/step_up":
            return (200, #"{"session_id":"ses_tr_1","access_token":"\#(trToken(2))","expires_in":600,"auth_time":1,"amr":["pwd"],"mfa":false}"#)
        case "POST /v1/client/mfa/totp/setup":
            return (200, #"{"secret":"S","otpauth_url":"otpauth://x"}"#)
        case "POST /v1/client/mfa/totp/enable":
            return (200, #"{"recovery_codes":["r1"]}"#)
        case "POST /v1/client/mfa/sms/setup", "POST /v1/client/mfa/sms/send":
            return (202, #"{"status":"code_sent"}"#)
        case "POST /v1/client/passkeys/register/start":
            return (200, #"{"passkey_token":"pkt_1","options":{"publicKey":{}},"expires_in":300}"#)
        case "GET /v1/client/passkeys":
            return (200, #"{"data":[]}"#)
        case "POST /v1/client/token":
            return (200, "{\(pairJSON(3))}")
        case "POST /v1/client/sign_out":
            return (204, "")
        default:
            return (404, #"{"error":{"code":"not_found","message":"\#(method) \#(path)"}}"#)
        }
    }
}

/// Storage holding a session as an earlier version stored it.
private func storedSession(host: String? = nil, user: String = trUserJSON(), accessToken: String = trToken(0)) async throws -> SessionStorage {
    let hostField = host.map { #""host":"\#($0)","# } ?? ""
    let expires = Int64(Date().timeIntervalSince1970 * 1000) + 600_000
    let storage = MemorySessionStorage()
    try await storage.set(
        "foxlogin:pk_live_eu_x",
        value: #"{\#(hostField)"user":\#(user),"refresh_token":"rt0","access_token":"\#(accessToken)","expires_at":\#(expires),"session_id":"ses_tr_1"}"#
    )
    return storage
}

final class RegionsTests: XCTestCase {
    private func useAccount(_ fox: FoxLoginClient) async throws {
        _ = try await fox.getProfile()
        _ = try await fox.updateProfile(name: "Elif K.")
        _ = try await fox.stepUp(password: "pw")
        _ = try await fox.setupTotp()
        _ = try await fox.enableTotp(code: "123456")
        _ = try await fox.setupSmsMfa(phone: "+905321234567")
        _ = try await fox.sendSmsMfaCode()
        _ = try await fox.startPasskeyRegistration()
        _ = try await fox.listPasskeys()
        let refreshed = try await fox.refresh()
        XCTAssertNotNil(refreshed, "refresh keeps the session")
        await fox.signOut()
    }

    func testTRAccountSignedInThroughEUKeyUsesTRAfterSignIn() async throws {
        let transport = TwoRegionTransport()
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", transport: transport)
        let result = try await fox.signIn(email: "elif@example.com", password: "pw")
        guard case .mfaRequired = result else { return XCTFail("expected mfa_required, got \(result)") }
        _ = try await fox.verifyMfa(mfaToken: "mfa_1", code: "123456")
        let accountHost = await fox.accountHost()
        XCTAssertEqual(accountHost, "https://tr.auth.foxlogin.app")
        try await useAccount(fox)
        let hosts = await transport.calls.signedInHosts()
        XCTAssertGreaterThanOrEqual(hosts.count, 11)
        XCTAssertEqual(Set(hosts), [trRegionHost])
    }

    func testStoredTRSessionWithEUHostIsUsedAtTR() async throws {
        let transport = TwoRegionTransport()
        let storage = try await storedSession(host: "https://eu.auth.foxlogin.app")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: storage, transport: transport)
        try await useAccount(fox)
        let hosts = await transport.calls.signedInHosts()
        XCTAssertEqual(Set(hosts), [trRegionHost])
    }

    func testTokenRgnThenUserIdNameTheRegionWithoutUserRegion() async throws {
        for access in [trToken(0), "opaque"] {
            let transport = TwoRegionTransport()
            let storage = try await storedSession(user: trUserJSON(region: ""), accessToken: access)
            let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: storage, transport: transport)
            _ = try await fox.stepUp(password: "pw")
            _ = try await fox.setupTotp()
            let hosts = await transport.calls.signedInHosts()
            XCTAssertEqual(Set(hosts), [trRegionHost])
        }
    }

    func testWrongRegionIsFollowedOnceAndRemembered() async throws {
        let transport = TwoRegionTransport(wrongRegion: true)
        let storage = try await storedSession(host: "https://eu.auth.foxlogin.app", user: trUserJSON(region: "", id: "usr_1"), accessToken: "opaque")
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: storage, transport: transport)
        _ = try await fox.stepUp(password: "pw")
        var hosts = await transport.calls.signedInHosts()
        XCTAssertEqual(hosts, [euRegionHost, trRegionHost])
        _ = try await fox.setupTotp()
        hosts = await transport.calls.signedInHosts()
        XCTAssertEqual(hosts, [euRegionHost, trRegionHost, trRegionHost])

        // Another error is not retried.
        let otherStorage = try await storedSession(host: "https://eu.auth.foxlogin.app", user: trUserJSON(region: "", id: "usr_1"), accessToken: "opaque")
        let other = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: otherStorage, transport: TwoRegionTransport())
        do {
            _ = try await other.stepUp(password: "pw")
            XCTFail("expected invalid_token")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "invalid_token")
        }
    }

    func testServerNumberAfterTheRegionIsReadAsTheRegion() async throws {
        for (id, host) in [
            ("usr_eu1_8f2c91a7", "https://eu.auth.foxlogin.app"),
            ("usr_tr12_8f2c91a7", "https://tr.auth.foxlogin.app"),
            ("usr_eu_8f2c91a7", "https://eu.auth.foxlogin.app"),
            ("usr_tr_8f2c91a7", "https://tr.auth.foxlogin.app"),
        ] {
            let storage = try await storedSession(user: trUserJSON(region: "", id: id), accessToken: "opaque")
            let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: storage, transport: TwoRegionTransport())
            let accountHost = await fox.accountHost()
            XCTAssertEqual(accountHost, host, id)
        }
        XCTAssertEqual(try regionFromPublishableKey("pk_live_eu1_abc"), "eu")
        XCTAssertEqual(try FoxLoginClient(publishableKey: "pk_live_eu1_x").baseURL.absoluteString, "https://eu.auth.foxlogin.app")
        XCTAssertThrowsError(try regionFromPublishableKey("pk_live_1x_abc"))
        XCTAssertThrowsError(try regionFromPublishableKey("pk_live_e1u_abc"))
    }

    func testEUAccountWithBaseURLOverrideStaysOnThatHost() async throws {
        let transport = TwoRegionTransport()
        let storage = try await storedSession(user: trUserJSON(region: "EU", id: "usr_eu_1"))
        let fox = try FoxLoginClient(
            publishableKey: "pk_live_eu_x",
            baseURL: URL(string: "https://eu-staging.example/")!,
            storage: storage,
            transport: transport
        )
        let host = await fox.accountHost()
        XCTAssertEqual(host, "https://eu-staging.example")
    }
}

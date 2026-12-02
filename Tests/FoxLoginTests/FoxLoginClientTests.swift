import XCTest
@testable import FoxLogin

private let testUser: [String: Any] = [
    "id": "usr_eu_1",
    "region": "EU",
    "email": "a@b.com",
    "email_verified": true,
    "name": NSNull(),
    "country": "DE",
    "status": "active",
    "labels": [String: String](),
    "created_at": "2026-12-02T00:00:00Z",
    "last_sign_in_at": NSNull(),
]

private func pair(_ n: Int) -> [String: Any] {
    [
        "session_id": "ses_1",
        "access_token": "at\(n)",
        "refresh_token": "rt\(n)",
        "token_type": "Bearer",
        "expires_in": 600,
    ]
}

private func merged(_ dicts: [String: Any]...) -> [String: Any] {
    dicts.reduce(into: [:]) { result, dict in
        for (key, value) in dict { result[key] = value }
    }
}

final class FoxLoginClientTests: XCTestCase {
    func testRegionComesFromThePublishableKey() throws {
        XCTAssertEqual(try regionFromPublishableKey("pk_live_tr_abc"), "tr")

        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x")
        XCTAssertEqual(fox.baseURL.absoluteString, "https://eu.auth.foxlogin.app")

        XCTAssertThrowsError(try regionFromPublishableKey("pk_live_abc")) { error in
            XCTAssertTrue(error is FoxLoginError)
        }
    }

    func testSignInStoresSessionAndSendsPublishableKey() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1))),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)

        var observedStates: [String] = []
        let stream = await fox.changes()
        let collectorTask = Task {
            for await state in stream {
                switch state {
                case .signedIn: observedStates.append("signed_in")
                case .signedOut: observedStates.append("signed_out")
                }
            }
        }

        let user = try await fox.signIn(email: "a@b.com", password: "pw")
        XCTAssertEqual(user.id, "usr_eu_1")

        let calls = await transport.recorder.calls
        XCTAssertEqual(calls.first?.headers["x-fox-publishable-key"], "pk_live_eu_x")

        let token = try await fox.getToken()
        XCTAssertEqual(token, "at1")

        // Give the AsyncStream a moment to deliver the yielded state, then stop collecting.
        try await Task.sleep(nanoseconds: 50_000_000)
        collectorTask.cancel()
        XCTAssertEqual(observedStates, ["signed_in"])
    }

    func testConcurrentGetTokenCallsShareOneRefresh() async throws {
        let counter = Counter()
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1), ["expires_in": 30])),
            "/v1/client/token": .handler { _ in
                try? await Task.sleep(nanoseconds: 20_000_000)
                let n = await counter.incrementAndGet()
                return (200, pair(n), [:])
            },
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "pw")

        async let t1 = fox.getToken()
        async let t2 = fox.getToken()
        async let t3 = fox.getToken()
        let tokens = try await [t1, t2, t3]

        XCTAssertEqual(tokens, ["at2", "at2", "at2"])
        let refreshCalls = await transport.recorder.count(path: "/v1/client/token")
        XCTAssertEqual(refreshCalls, 1)
    }

    func testInvalidRefreshTokenSignsOut() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(status: 200, body: merged(["user": testUser], pair(1), ["expires_in": 1])),
            "/v1/client/token": .response(status: 401, body: ["error": ["code": "invalid_refresh_token", "message": "x"]]),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_eu_x", storage: MemorySessionStorage(), transport: transport)
        _ = try await fox.signIn(email: "a@b.com", password: "pw")

        let token = try await fox.getToken()
        XCTAssertNil(token)

        let state = await fox.state
        switch state {
        case .signedOut: break
        case .signedIn: XCTFail("expected signedOut")
        }
    }

    func testErrorsCarryCodeStatusAndRetryAfter() async throws {
        let transport = MockTransport(routes: [
            "/v1/client/sign_in": .response(
                status: 429,
                body: ["error": ["code": "rate_limited", "message": "slow", "retryable": true]],
                headers: ["Retry-After": "60"]
            ),
        ])
        let fox = try FoxLoginClient(publishableKey: "pk_live_tr_x", storage: MemorySessionStorage(), transport: transport)

        do {
            _ = try await fox.signIn(email: "a@b.com", password: "pw")
            XCTFail("expected signIn to throw")
        } catch let error as FoxLoginError {
            XCTAssertEqual(error.code, "rate_limited")
            XCTAssertEqual(error.retryAfter, 60)
            XCTAssertEqual(error.status, 429)
        }
    }
}

private actor Counter {
    private var value = 1
    func incrementAndGet() -> Int {
        value += 1
        return value
    }
}

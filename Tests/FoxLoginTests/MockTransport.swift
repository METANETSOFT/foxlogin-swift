import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import FoxLogin

/// One recorded call made through a `MockTransport`.
struct RecordedCall: @unchecked Sendable {
    let host: String
    let method: String
    let path: String
    let headers: [String: String]
    let bodyJSON: [String: Any]
}

/// Thread-safe recorder for calls made through `MockTransport`, since the
/// transport protocol is `Sendable` and may be invoked from several tasks.
actor CallRecorder {
    private(set) var calls: [RecordedCall] = []

    func record(_ call: RecordedCall) {
        calls.append(call)
    }

    func count(path: String) -> Int {
        calls.filter { $0.path == path }.count
    }
}

/// A canned response, or a handler for a route in `MockTransport`.
enum MockRoute {
    case response(status: Int, body: [String: Any]?, headers: [String: String] = [:])
    case handler(@Sendable (RecordedCall) async -> (Int, [String: Any]?, [String: String]))
}

/// A `FoxLoginTransport` that replays canned JSON responses by request path,
/// for offline tests — the Swift equivalent of the `mockFetch` helper used
/// by the TypeScript reference SDK's test suite.
final class MockTransport: FoxLoginTransport, @unchecked Sendable {
    private let routes: [String: MockRoute]
    let recorder = CallRecorder()

    init(routes: [String: MockRoute]) {
        self.routes = routes
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let path = request.url?.path ?? ""
        let host = request.url?.host ?? ""
        let method = request.httpMethod ?? "GET"
        let bodyJSON: [String: Any]
        if let bodyData = request.httpBody, let decoded = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any] {
            bodyJSON = decoded
        } else {
            bodyJSON = [:]
        }
        var headerFields: [String: String] = [:]
        for (key, value) in request.allHTTPHeaderFields ?? [:] {
            headerFields[key.lowercased()] = value
        }
        // The discovery document: answered 404 (the client then uses its
        // built-in hosts and paths) and not recorded, unless a test routes it.
        if path == "/.well-known/foxlogin-configuration" && routes[path] == nil {
            return try Self.makeResponse(url: request.url!, status: 404, body: ["error": ["code": "not_found", "message": "nope"]], headers: [:])
        }
        await recorder.record(RecordedCall(host: host, method: method, path: path, headers: headerFields, bodyJSON: bodyJSON))

        guard let route = routes[path] else {
            return try Self.makeResponse(url: request.url!, status: 404, body: ["error": ["code": "not_found", "message": "nope"]], headers: [:])
        }
        switch route {
        case .response(let status, let body, let headers):
            return try Self.makeResponse(url: request.url!, status: status, body: body, headers: headers)
        case .handler(let handler):
            let call = RecordedCall(host: host, method: method, path: path, headers: headerFields, bodyJSON: bodyJSON)
            let (status, body, headers) = await handler(call)
            return try Self.makeResponse(url: request.url!, status: status, body: body, headers: headers)
        }
    }

    private static func makeResponse(url: URL, status: Int, body: [String: Any]?, headers: [String: String]) throws -> (Data, HTTPURLResponse) {
        let data: Data
        if status == 204 || body == nil {
            data = Data()
        } else {
            data = try JSONSerialization.data(withJSONObject: body as Any)
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        return (data, response)
    }
}

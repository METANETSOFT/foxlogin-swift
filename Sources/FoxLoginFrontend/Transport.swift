import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The HTTP transport used by `FoxLoginClient`. Injectable so tests can stub
/// network calls — either implement this protocol directly, or wrap a
/// `URLSession` configured with a custom `URLProtocol` and pass it to
/// `URLSessionTransport`.
public protocol FoxLoginTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// The default transport: a thin wrapper over `URLSession`.
public struct URLSessionTransport: FoxLoginTransport {
    private let session: URLSession

    /// - Parameter session: Pass a session built with a custom `URLProtocol`
    ///   (via `URLSessionConfiguration.protocolClasses`) to intercept requests in tests.
    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw FoxLoginError(status: 0, code: "invalid_response", message: "Expected an HTTP response")
        }
        return (data, httpResponse)
    }
}

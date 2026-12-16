import FoxLoginFrontend

// FoxLoginSwiftUI (product `FoxLoginSwiftUI`): the Fox Login client in SwiftUI. A separate
// product, so an app that does not import it does not build it.
//
//   @main struct MyApp: App {
//       let fox = try! FoxLoginFrontend(publishableKey: "pk_live_eu_…")
//       var body: some Scene {
//           WindowGroup { ContentView().foxLogin(fox) }
//       }
//   }
//
//   struct ContentView: View {
//       @EnvironmentObject var auth: FoxAuthModel
//       var body: some View {
//           SignedIn { Text("Hello \(auth.user?.username ?? "")") }
//           SignedOut { SignInView() }
//       }
//   }
//
// The state is `.loading` until the stored session has been read, then follows the client's
// `changes()` (sign-in, refresh, profile changes, sign-out).

/// Whether the stored session has been read and whether someone is signed in.
public enum FoxAuthStatus: Sendable, Equatable {
    case loading
    case signedIn
    case signedOut
}

/// The auth state the views show: `status`, `user`, `isLoaded`, `isSignedIn`.
public struct FoxAuthSnapshot: Sendable, Equatable {
    public let status: FoxAuthStatus
    public let user: FoxUser?

    public var isLoaded: Bool { status != .loading }
    public var isSignedIn: Bool { status == .signedIn }

    /// The snapshot before the stored session has been read.
    public static let loading = FoxAuthSnapshot(status: .loading, user: nil)

    public init(status: FoxAuthStatus, user: FoxUser?) {
        self.status = status
        self.user = user
    }

    /// The snapshot of a client state.
    public init(_ state: AuthState) {
        switch state {
        case .signedIn(let user): self.init(status: .signedIn, user: user)
        case .signedOut: self.init(status: .signedOut, user: nil)
        }
    }
}

#if canImport(SwiftUI) && canImport(Combine)
import Combine
import SwiftUI

/// The client's auth state as an `ObservableObject`, updated on the main actor. Usually made by
/// `.foxLogin(_:)` and read with `@EnvironmentObject var auth: FoxAuthModel`.
@MainActor
public final class FoxAuthModel: ObservableObject {
    public let fox: FoxLoginFrontend
    @Published public private(set) var snapshot: FoxAuthSnapshot = .loading
    private var task: Task<Void, Never>?

    public var status: FoxAuthStatus { snapshot.status }
    public var user: FoxUser? { snapshot.user }
    public var isLoaded: Bool { snapshot.isLoaded }
    public var isSignedIn: Bool { snapshot.isSignedIn }

    public init(_ fox: FoxLoginFrontend) {
        self.fox = fox
        task = Task { [weak self] in
            let changes = await fox.changes()
            await fox.ready()
            let first = FoxAuthSnapshot(await fox.state)
            self?.snapshot = first
            for await state in changes {
                guard let self else { return }
                let next = FoxAuthSnapshot(state)
                if next != self.snapshot { self.snapshot = next }
            }
        }
    }

    deinit {
        task?.cancel()
    }

    /// A valid access token (refreshed when needed), or `nil` when signed out. Send it as
    /// `Authorization: Bearer`.
    public func getToken() async throws -> String? {
        try await fox.getToken()
    }

    public func signOut() async {
        await fox.signOut()
    }
}

extension View {
    /// Makes a ``FoxAuthModel`` of `fox` available to ``SignedIn``, ``SignedOut`` and
    /// `@EnvironmentObject var auth: FoxAuthModel` below this view.
    public func foxLogin(_ fox: FoxLoginFrontend) -> some View {
        modifier(FoxLoginModifier(fox: fox))
    }

    /// Makes `model` available below this view (to share one model with code outside SwiftUI).
    public func foxLogin(model: FoxAuthModel) -> some View {
        environmentObject(model)
    }
}

private struct FoxLoginModifier: ViewModifier {
    let fox: FoxLoginFrontend
    @StateObject private var model: FoxAuthModel

    init(fox: FoxLoginFrontend) {
        self.fox = fox
        _model = StateObject(wrappedValue: FoxAuthModel(fox))
    }

    func body(content: Content) -> some View {
        content.environmentObject(model)
    }
}

/// Shows its content only when signed in.
public struct SignedIn<Content: View>: View {
    @EnvironmentObject private var auth: FoxAuthModel
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        if auth.status == .signedIn { content }
    }
}

/// Shows its content only when signed out (not while loading).
public struct SignedOut<Content: View>: View {
    @EnvironmentObject private var auth: FoxAuthModel
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        if auth.status == .signedOut { content }
    }
}
#endif

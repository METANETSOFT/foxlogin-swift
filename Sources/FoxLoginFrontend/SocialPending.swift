import Foundation

/// A social sign-in (or link) this client started, for `FoxLoginSocial`. In memory, because the
/// URL builders cannot await the storage. A link has no verifier.
package final class SocialPendingBox: @unchecked Sendable {
    package struct Pending: Sendable {
        package let state: String
        package let verifier: String?
        package let at: Date
        package init(state: String, verifier: String?, at: Date) {
            self.state = state
            self.verifier = verifier
            self.at = at
        }
    }

    private let lock = NSLock()
    private var value: Pending?

    package init() {}

    /// The pending sign-in while it is live (15 minutes after the last start).
    package var live: Pending? {
        lock.lock()
        defer { lock.unlock() }
        return value.flatMap { Date().timeIntervalSince($0.at) < 15 * 60 ? $0 : nil }
    }

    package func set(_ pending: Pending?) {
        lock.lock()
        defer { lock.unlock() }
        value = pending
    }
}

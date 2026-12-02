# FoxLogin

Official [Fox Login](https://foxlogin.app) client SDK for Swift (iOS 15+ / macOS 12+) —
sign up, sign in, session refresh and an observable auth state, built on async/await.

## Install

Swift Package Manager:

```swift
.package(url: "https://github.com/foxlogin/foxlogin-swift.git", from: "0.1.0")
```

Add `"FoxLogin"` to your target's dependencies.

## Quick start

```swift
import FoxLogin

let fox = try FoxLoginClient(publishableKey: "pk_live_eu_...")
// Region (eu, tr, ...) is read from the publishable key — you never pass it.

try await fox.signUp(email: "a@b.com", password: "secret12", country: "DE")
// Always resolves (also when the address already has an account); check email for a code.

let user = try await fox.verifySignUp(email: "a@b.com", code: "123456")

let signedInUser = try await fox.signIn(email: "a@b.com", password: "secret12")

// Send this as `Authorization: Bearer <token>` to your backend. Refreshes
// automatically when it has under 60s left; concurrent callers share one refresh.
let token = try await fox.getToken()

Task {
    for await state in await fox.changes() {
        switch state {
        case .signedIn(let user):
            print("signed in as \(user.email)")
        case .signedOut:
            print("signed out")
        }
    }
}

await fox.signOut()
```

`FoxLoginClient` is an `actor`: every call is isolated to it, so it's safe to share one
instance across your app without extra locking.

### Session storage

By default the session lives in memory only (gone on relaunch). Pass `KeychainSessionStorage`
to persist it in the Keychain (Apple platforms only):

```swift
let fox = try FoxLoginClient(
    publishableKey: "pk_live_eu_...",
    storage: KeychainSessionStorage()
)
```

Implement `SessionStorage` yourself for anything else.

### Errors

Every failing call throws `FoxLoginError` with `status`, `code`, `message`, `retryable`,
`retryAfter` (seconds, from `Retry-After`), `region` and `details`:

```swift
do {
    try await fox.signIn(email: email, password: password)
} catch let error as FoxLoginError {
    if error.retryable, let retryAfter = error.retryAfter {
        // back off for retryAfter seconds
    }
}
```

### Testing / self-hosting

Override the host with `baseURL`, and inject your own `FoxLoginTransport` — or a `URLSession`
built with a custom `URLProtocol` wrapped in `URLSessionTransport` — for offline tests:

```swift
let fox = try FoxLoginClient(
    publishableKey: "pk_live_eu_x",
    baseURL: URL(string: "https://example.test")!,
    transport: MyMockTransport()
)
```

## Platform notes

On Linux, `FoxLogin` imports `FoundationNetworking` for `URLSession` behind
`#if canImport(FoundationNetworking)`; on Apple platforms, plain `Foundation` is enough.
`KeychainSessionStorage` is compiled only `#if canImport(Security)`, so it is unavailable on
Linux — use `MemorySessionStorage` or your own `SessionStorage` there.

## Development

```bash
swift build
swift test
```

## License

MIT

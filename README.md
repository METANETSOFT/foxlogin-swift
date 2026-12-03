# FoxLogin

Official [Fox Login](https://foxlogin.app) client SDK for Swift (iOS 15+ / macOS 12+) —
sign up, sign in, session refresh and an observable auth state, built on async/await.

## Install

Swift Package Manager:

```swift
.package(url: "https://github.com/foxlogin/foxlogin-swift.git", from: "0.4.0")
```

Add `"FoxLogin"` to your target's dependencies.

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

## Quick start

```swift
import FoxLogin

let fox = try FoxLoginClient(publishableKey: "pk_live_eu_...")
// Region (eu, tr, ...) is read from the publishable key — you never pass it.

try await fox.signUp(email: "a@b.com", password: "secret12", country: "DE")
// Always resolves (also when the address already has an account); check email for a code.

switch try await fox.verifySignUp(email: "a@b.com", code: "123456") {
case .signedIn(let user):
    print("signed in as \(user.email)")
case .mfaRequired(let mfaToken):
    // ask the user for their authenticator app's 6-digit code, then:
    let user = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
    print("signed in as \(user.email) after MFA")
}

// `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` all resolve to a
// `SignInResult`: `.signedIn(user)` (the session is stored) or `.mfaRequired(mfaToken:)`
// (nothing is stored — ask the user for their code and call `verifyMfa`).
_ = try await fox.signIn(email: "a@b.com", password: "secret12")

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

### Passwordless sign-in and password reset

```swift
try await fox.sendSignInCode(email: "a@b.com") // always resolves
switch try await fox.signInWithCode(email: "a@b.com", code: "123456") {
case .signedIn(let user): print("signed in as \(user.email)")
case .mfaRequired(let mfaToken): _ = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
}

try await fox.startPasswordReset(email: "a@b.com") // always resolves
_ = try await fox.confirmPasswordReset(email: "a@b.com", code: "654321", password: "new-password")
// ends all other sessions
```

### Sign in with Google

```swift
import AuthenticationServices

// The redirect URI must be listed under Redirect URLs in the dashboard.
let state = UUID().uuidString
let startURL = fox.googleSignInURL(redirectURI: "myapp://auth", state: state)
let session = ASWebAuthenticationSession(url: startURL, callbackURLScheme: "myapp") { url, _ in
    guard let url else { return }
    Task {
        switch try parseGoogleRedirect(url, expectedState: state) {
        case .code(let code, _)?:
            try await fox.exchangeGoogleCode(code)                 // .signedIn or .mfaRequired
        case .countryRequired(let ticket, _)?:
            try await fox.completeGoogleSignUp(ticket: ticket, country: "TR") // ask the user
        case .error(let error, _)?:
            print("Google sign-in did not finish: \(error)")     // e.g. "access_denied"
        case nil:
            break                                                 // not a Fox Login return
        }
    }
}
session.start()
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign-up fields

```swift
let app = try await fox.getAppConfig() // sign-in methods, providers and user fields
// app.fieldMode("username") == "required" -> show a required username input
try await fox.signUp(email: email, password: password, country: "TR",
                     profile: ["username": "ayse", "plan": "pro"])
```

A missing or invalid field throws `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `error.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403). `FoxUser.profile` holds the field values.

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

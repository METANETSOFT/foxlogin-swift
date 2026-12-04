# FoxLogin

Official [Fox Login](https://foxlogin.app) client SDK for Swift (iOS 15+ / macOS 12+) —
sign up, sign in, session refresh and an observable auth state, built on async/await.

## Install

Swift Package Manager:

```swift
.package(url: "https://github.com/METANETSOFT/foxlogin-swift.git", from: "0.9.0")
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
case .mfaSetupRequired(let mfaToken):
    // the application requires 2FA: see "Two-factor authentication" below
    _ = try await fox.setupTotp(mfaToken: mfaToken)
}

// `signIn`, `verifySignUp`, `signInWithCode`, `signInWithSms` and `confirmPasswordReset` all
// resolve to a `SignInResult`: `.signedIn(user)` (the session is stored), `.mfaRequired(mfaToken:)`
// (nothing is stored — ask the user for their code and call `verifyMfa`) or
// `.mfaSetupRequired(mfaToken:)` (the application requires 2FA and the user has none yet).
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

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
session calls (refresh, sign-out, 2FA, profile) to the user's region, and the Google code to
the region in the return URL (`fox_region`). Your code is the same for every user.

```swift
await fox.regionForCountry("TR") // "TR"
await fox.regionForCountry("DE") // "EU"
```

For tests or self-hosting, `regionHosts` overrides the host of a region:
`FoxLoginClient(publishableKey: key, regionHosts: ["EU": euURL, "TR": trURL])`.

### Check input before sending

```swift
isValidEmail("ayse@anka.com.tr")      // true
normalizePhone("+90 532 123 45 67")   // "+905321234567" (the country code is required)
isValidPhone("0532 123 45 67")        // false
isValidUsername("ece_k")              // true
let result = try await fox.checkAvailability(field: .username, value: "ece")
// result.available == true, result.value is the normalised value
```

`checkAvailability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `signUp` throws `invalid_email` or `invalid_field`
(`details["field"] == "phone"`) for a malformed email or phone before sending anything.

### Users edit their profile

```swift
let me = try await fox.getProfile()
try await fox.updateProfile(name: "Ece", profile: ["username": "ece"]) // only "user can edit" fields
```

Both throw `signed_out` (401) when nobody is signed in. Errors name the field in
`details["field"]`: `field_not_editable`, `missing_field`, `invalid_field` (400) and
`field_taken` (409). The stored user is updated and `changes()` fires.

### Passwordless sign-in and password reset

```swift
try await fox.sendSignInCode(email: "a@b.com") // always resolves
switch try await fox.signInWithCode(email: "a@b.com", code: "123456") {
case .signedIn(let user): print("signed in as \(user.email)")
case .mfaRequired(let mfaToken): _ = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
case .mfaSetupRequired(let mfaToken): _ = try await fox.setupTotp(mfaToken: mfaToken)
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
        case .code(let code, _, let region)?:
            try await fox.exchangeGoogleCode(code, region: region) // .signedIn or .mfaRequired
        case .countryRequired(let ticket, _)?:
            try await fox.completeGoogleSignUp(ticket: ticket, country: "TR") // ask the user
        case .profileRequired(let ticket, let fields, let country, _)?:
            // The application requires fields Google doesn't give (`fields`, e.g. ["username"]).
            // Ask for them (and the country when `country` is nil); fix errors and send again.
            try await fox.completeGoogleSignUp(ticket: ticket, country: country ?? "TR",
                                               profile: ["username": "ada"])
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

### Sign in with an SMS code

```swift
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
try await fox.sendSmsCode(phone: "+905321234567") // always resolves; invalid_field for a bad number
let result = try await fox.signInWithSms(phone: "+905321234567", code: "123456")
```

The code is sent from (and checked at) the region of the user with that number.

### Only some countries (IP check)

```swift
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
let ip = try await fox.checkIp() // country "US", signUpAllowed false, signInAllowed true, ipCheck true
if !ip.signUpAllowed { print("Sign-up is not available in your country.") }
// The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```swift
// The signed-in user turns 2FA on in their settings:
let setup = try await fox.setupTotp()                 // show setup.otpauthURL as a QR code
let enabled = try await fox.enableTotp(code: "123456") // first code from the app
print(enabled.recoveryCodes)                           // show them once
try await fox.disableTotp(code: "654321")

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
if case .mfaSetupRequired(let mfaToken) = try await fox.signIn(email: email, password: password) {
    let setup = try await fox.setupTotp(mfaToken: mfaToken)
    let done = try await fox.enableTotp(code: "123456", mfaToken: mfaToken) // signed in
    print(done.user?.email ?? "", done.recoveryCodes)
}
```

`recoveryCodes` is empty when the application turned recovery codes off.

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

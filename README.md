# FoxLogin

Official [Fox Login](https://foxlogin.app) client SDK for Swift (iOS 15+ / macOS 12+) —
sign up, sign in, social and hosted sign-in, passkeys, two-factor, session refresh and an
observable auth state, built on async/await.

## Install

Swift Package Manager:

```swift
.package(url: "https://github.com/METANETSOFT/foxlogin-swift.git", from: "1.12.1")
```

Add `"FoxLogin"` to your app target's dependencies; on a server, add
`"FoxLoginServer"` for token verification (see below). The package depends on
[swift-crypto](https://github.com/apple/swift-crypto) (SHA-256 for PKCE, Ed25519 for token
verification).

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

## Two entry points: frontend and server

The package has a frontend side and a server side, and the import says which one code is for:

| Import | For | What |
| --- | --- | --- |
| `import FoxLoginFrontend` | the app (publishable key) | `FoxLoginFrontend`: configuration, sign-up (one call and in steps), password and email-code sign-in, password reset, `verifyMfa` with a code, tokens and refresh, profile, own sessions (`request`), sign-out, `locate`, availability and IP checks, discovery |
| `import FoxLoginServer` | your server (Vapor, Hummingbird, ...) | `FoxTokenVerifier`: session-token verification (this SDK has no Management API client; use a server SDK for that) |
| `import FoxLogin` | the app | everything of the frontend in one import, as in earlier versions (`FoxLoginClient`, `handleRedirect`) |
| `import FoxLoginSwiftUI` | a SwiftUI app | `.foxLogin(fox)`, `FoxAuthModel`, `SignedIn` / `SignedOut` (see "SwiftUI") |
| `import FoxLoginVapor` | a Vapor 4 server | `FoxAuthMiddleware`, `FoxRoleMiddleware`, `req.foxUser()` (see "Vapor middleware") |

Each frontend feature is its own SwiftPM product with extension methods on `FoxLoginFrontend`.
Add only the products you use to the app target: a feature you do not import is not compiled
into the app (nor is swift-crypto, which only `FoxLoginHosted`, `FoxLoginMagicLink` and
`FoxLoginSocial` need on the frontend).

| Product / import | Methods |
| --- | --- |
| `FoxLoginSocial` | `googleSignInURL`, `oauthSignInURL` (Google, Microsoft, GitHub, Apple), `exchangeGoogleCode`, `completeGoogleSignUp`, `handleSocialRedirect`, `parseGoogleRedirect`, `signInWithIdToken`, `startSocialEmailCode`, `finishSocialEmailCode`, `listSocialAccounts`, `startSocialLink`, `finishSocialLink`, `linkSocialNative`, `unlinkSocialAccount` |
| `FoxLoginMagicLink` | `sendMagicLink`, `signInWithMagicLink`, `signInWithMagicLinkCode`, `handleMagicLinkRedirect`, `createPkce` |
| `FoxLoginPasskeys` | `startPasskeyRegistration`, `finishPasskeyRegistration`, `listPasskeys`, `renamePasskey`, `deletePasskey`, `startPasskeySignIn`, `finishPasskeySignIn`, `startPasskeyMfa`, `finishPasskeyMfa` |
| `FoxLoginMfa` | `setupTotp`, `enableTotp`, `disableTotp`, `sendMfaSmsCode`, `setupSmsMfa`, `enableSmsMfa`, `sendSmsMfaCode`, `removeSmsMfa`, `stepUp` |
| `FoxLoginSms` | `sendSmsCode`, `signInWithSms` |
| `FoxLoginHosted` | `createPkce`, `hostedSignInURL`, `exchangeHostedCode`, `handleHostedRedirect`, `hostedSignOutURL` |
| `FoxLoginInvitations` | `lookupInvitation`, `acceptInvitation` |

`handleSocialRedirect` reads social returns only and `handleMagicLinkRedirect` sign-in links
only; `handleRedirect` of `FoxLogin` reads both.

```swift
// App target dependencies: "FoxLoginFrontend", "FoxLoginSocial"
import FoxLoginFrontend
import FoxLoginSocial

let fox = try FoxLoginFrontend(publishableKey: "pk_live_eu_...")
_ = try await fox.signIn(email: "a@b.com", password: "secret12")
let url = try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth", state: state)
// ... in the ASWebAuthenticationSession callback:
let result = try await fox.handleSocialRedirect(callbackURL, expectedState: state)
```

```swift
// Server target dependency: "FoxLoginServer"
import FoxLoginServer

let verifier = FoxTokenVerifier()
let claims = try await verifier.verify(token)   // FoxSessionClaims: sub, rgn, sid, amr, ...
```

`import FoxLogin` and `FoxLoginClient` keep working unchanged: `FoxLoginClient` is the same actor
as `FoxLoginFrontend`, with every feature's methods. The rest of this README uses it.

`state` and PKCE are mandatory. The SDK makes and keeps them in memory, which suits one user per
client. To keep them yourself: `let pkce = FoxLoginFrontend.createPkce()`, pass `state` and
`codeChallenge: pkce.challenge` to the URL, then `expectedState` and `codeVerifier: pkce.verifier`
to `handleRedirect`.

## Quick start

```swift
import FoxLogin

let fox = try FoxLoginClient(publishableKey: "pk_live_eu_...")
// Region (eu, tr, ...) is read from the publishable key — you never pass it.

try await fox.signUp(email: "a@b.com", password: "secret12", country: "DE")
// Always resolves (also when the address already has an account); check email for a code.

switch try await fox.verifySignUp(email: "a@b.com", code: "123456") {
case .signedIn(let user):
    print("signed in as \(user.email ?? user.username ?? user.id)") // email is optional
case .mfaRequired(let mfaToken, _):
    // the second value lists the factors the user has: "totp", "sms", "passkey"
    // ask the user for their authenticator app's 6-digit code, then:
    let user = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
    print("signed in as \(user.id) after MFA")
case .mfaSetupRequired(let mfaToken, _):
    // the application requires 2FA: see "Two-factor authentication" below
    _ = try await fox.setupTotp(mfaToken: mfaToken)
case .requirements(let owed):
    // the account still owes data or a verified identifier: see "Requirements" below
    print(owed.requirements)
}

// `signIn`, `verifySignUp`, `signInWithCode`, `signInWithSms` and `confirmPasswordReset` all
// resolve to a `SignInResult`: `.signedIn(user)` (the session is stored),
// `.mfaRequired(mfaToken:factors:)` (nothing is stored — ask the user for their code and call
// `verifyMfa`), `.mfaSetupRequired(mfaToken:factors:)` (the application requires 2FA and the
// user has none yet) or `.requirements(owed)` (signed in but restricted; nothing is stored).
_ = try await fox.signIn(email: "a@b.com", password: "secret12")

// Send this as `Authorization: Bearer <token>` to your backend. Refreshes
// automatically when it has under 60s left; concurrent callers share one refresh.
let token = try await fox.getToken()

Task {
    for await state in await fox.changes() {
        switch state {
        case .signedIn(let user):
            print("signed in as \(user.id)")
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
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`accountHost()` names its host), and the Google code to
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
case .mfaRequired(let mfaToken, _): _ = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456")
case .mfaSetupRequired(let mfaToken, _): _ = try await fox.setupTotp(mfaToken: mfaToken)
}

try await fox.startPasswordReset(email: "a@b.com") // always resolves; returns "code_sent"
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
        case .magicLink(let token, let region)?:
            try await fox.signInWithMagicLink(token: token, region: region) // see "Sign-in links"
        case .emailCodeRequired(let ticket, let region, _)?:
            try await fox.startSocialEmailCode(ticket: ticket, region: region) // see below
        case .socialLinkReady(let ticket, let region, _)?:
            try await fox.finishSocialLink(ticket: ticket, region: region)     // linking while signed in
        case nil:
            break                                                 // not a Fox Login return
        }
    }
}
session.start()
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases. For Microsoft, GitHub and Apple, and for less code, see
"Social sign-in and the redirect handler" below.

### Sign in with an SMS code

```swift
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
try await fox.sendSmsCode(phone: "+905321234567") // always resolves; invalid_field for a bad number
let result = try await fox.signInWithSms(phone: "+905321234567", code: "123456")
```

The code is sent from (and checked at) the region of the user with that number.

### Sign in with a username

```swift
// When the application lets users sign in with their username (`sign_in.username`):
let app = try await fox.getAppConfig()
if app.signIn.username == true {
    _ = try await fox.signIn(identifier: "ece_k", password: "secret12") // or an email address
}
let located = try await fox.locate(username: "ece_k") // region and host of that user
```

`signIn(identifier:password:)` sends `{identifier, password}`. An identifier without `@` is
located by username (when `signIn.username` is on), so the call goes to the user's region; a
wrong or unknown username answers like a wrong password (`invalid_credentials`, 401).
`signIn(email:password:)` keeps sending `email`.

### Sign in with an email, a phone or a username

A user signs in with an email address, a phone number (E.164) or a username; the email may be
missing. `AppConfig.identifiers` says which kinds sign-up takes (`off`, `optional`,
`required`) and the default calling code. `FoxUser.email`,
`phone` and `username` are optional (the primary value of each kind); `emailVerified` and
`phoneVerified` tell whether they are verified; `identifiers` (when sent) lists every value.

```swift
// One sign-in box: email, phone or username. The SDK finds the user's region.
_ = try await fox.signIn(identifier: typed, password: password)

// Sign-up with any identifiers (at least one). Email or phone → a code is sent;
// username only → signed in at once.
switch try await fox.signUp(SignUpInput(phone: "+905321234567", username: "ece", password: "secret12", country: "TR")) {
case .verificationSent(let channel): // "email" or "phone"
    _ = try await fox.verifySignUp(.phone("+905321234567"), code: code)
case .completed(let result):
    print(result)
}
// Sign-up in steps by phone: startSignUp(.phone(…), country:), checkSignUpCode(.phone(…), code:),
// completeSignUp(.phone(…), code:, password:); username only: completeSignUp(.username("ece"), password:, country: "TR").

try await fox.sendSignInCode(identifier: typed)                 // email code or SMS, by kind
_ = try await fox.verifySignInCode(identifier: typed, code: code)
try await fox.startPasswordReset(.identifier(typed))            // phone → SMS code
_ = try await fox.confirmPasswordReset(.identifier(typed), code: code, password: newPassword)
let region = try await fox.locate(.phone("+905321234567"))      // or .email / .username / .identifier
let host = try await fox.hostForIdentifier(typed)
```

End users no longer pick labels at sign-up (the server answers `400 labels_not_allowed`).

#### Let users choose a label

Show the choices in your app, send the choice to your backend, and set it there with the
secret key (`PUT /v1/applications/{app_id}/users/{user_id}/labels`, e.g. with a server SDK's
`setLabels(userId, labels)`). This package has no secret-key client: never put a secret key in
an app.

#### Requirements

A right sign-in can answer `.requirements(owed)` when the account still owes something:
`data_required` (`owed.fields`, `owed.identifiers`), `verification_required` (`owed.verify`)
or `mfa_setup_required`. Nothing is stored as signed in; the client keeps
`owed.requirementsToken`, which works only for `getProfile`, `updateProfile`, identifier changes
and `completeRequirements()`. Every other call and every server verifier answers
`403 requirements_pending`.

```swift
if case .requirements(let owed) = try await fox.signIn(identifier: typed, password: password) {
    if owed.fields.contains("name") { _ = try await fox.updateProfile(name: "Ece") }
    for missing in owed.identifiers {   // e.g. "email"
        let change = try await fox.startIdentifierChange(action: .add, kind: missing, value: newValue)
        _ = try await fox.confirmIdentifierChange(changeId: change.id, code: codeFromEmail)
    }
    _ = try await fox.completeRequirements() // .signedIn, or .requirements again
}
```

`verifyMfa` and `finishPasskeyMfa` throw `requirements_pending` (with `requirements_token` in
`details`) when the second step leads to requirements; `completeRequirements()` works then too.

#### Change an email, a phone or a username

```swift
let mine = try await fox.listIdentifiers() // identifiers, factors (totp, passkey, recovery codes), frozen
let change = try await fox.startIdentifierChange(action: .change, kind: "email",
                                                 identifierId: mine.identifiers[0].id, value: "new@b.com")
// change.steps: factor (TOTP / passkey / recovery code), new_code (code to the new value)
_ = try await fox.submitFactor(changeId: change.id, factor: .totp(totpCode))
// or: let p = try await fox.passkeyOptionsForChange(changeId: change.id)
//     _ = try await fox.submitFactor(changeId: change.id, factor: .passkey(token: p.passkeyToken, credential: json))
let done = try await fox.confirmIdentifierChange(changeId: change.id, code: newCode) // done.user, done.identifiers
// resendIdentifierChangeCode, cancelIdentifierChange, makeIdentifierPrimary(identifierId:),
// disputeIdentifierChange(token:) (from the notice link), restoreIdentifierDispute(disputeId:factor:)
```

Adding, changing or deleting an identifier needs an authenticator app, a passkey or recovery
codes (`403 strong_factor_required`, `error.requiredFactors`); SMS and email codes never count.
Email or phone add / change: `factor` then `new_code`; delete or username: `factor` only. No
code goes to the old value. The first channel of an account without a verified email or phone
(a username-only account), or a kind the app requires and the account lacks, needs only the
code to the new value (a username: nothing). `submitOldCode` is deprecated: only changes
started before 2026-12-15 carry an `old_code` step. `updateProfile` can't change `phone`,
`username` or `email` (`409 identifier_change_2fa_required`,
`error.isIdentifierChange2faRequired`; `details`: `field`, `factors` — empty means set up a
strong factor first — and `steps`). `identifier_change_required` (409) is the Management API
code: an application owner changes identifiers directly, without codes or 2FA.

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
if case .mfaSetupRequired(let mfaToken, _) = try await fox.signIn(email: email, password: password) {
    let setup = try await fox.setupTotp(mfaToken: mfaToken)
    let done = try await fox.enableTotp(code: "123456", mfaToken: mfaToken) // signed in
    print(done.user?.email ?? "", done.recoveryCodes)
}
```

`recoveryCodes` is empty when the application turned recovery codes off.

### Sign-up in steps

Instead of `signUp` + `verifySignUp` you can ask for the email first, then the code, then the
password, and create the account only at the end:

```swift
try await fox.startSignUp(email: "a@b.com", country: "TR") // "verification_sent", always
try await fox.checkSignUpCode(email: "a@b.com", code: "123456") // "code_valid"; does not use it up
let result = try await fox.completeSignUp(email: "a@b.com", code: "123456",
                                          password: "secret12", name: "Ayşe",
                                          profile: ["username": "ayse"])
```

`startSignUp` goes to the region of `country` and follows one `wrong_region` answer.
`completeSignUp` resolves like `signIn`.

### Password reset by link

When the application sends reset links (`app.passwordResetMethod == "link"`), pass the page of
your app that should open:

```swift
let status = try await fox.startPasswordReset(email: "a@b.com",
                                              redirectURL: "https://myapp.example/reset")
// "link_sent" (or "code_sent" when the application sends codes)

// On that page, with the `prt_…` token from the link:
try await fox.checkPasswordResetLink(token: token)                 // "valid", or throws
_ = try await fox.confirmPasswordResetLink(token: token, password: "new-password")
// signs in and ends the user's other sessions
```

### Sign-in links

`sendMagicLink` emails a sign-in link and a six-digit code. The link works once, for 15 minutes,
and only where it was asked for: the SDK makes a PKCE verifier, sends its challenge with the
request and the verifier with the sign-in.

**In an app: one client.** The client keeps the verifier in its session storage. Give it a storage
that lasts, such as `KeychainSessionStorage`, so an app that was closed in the meantime still finds
it; the default keeps everything in memory.

```swift
let fox = try FoxLoginClient(publishableKey: "pk_live_eu_...", storage: KeychainSessionStorage())

try await fox.sendMagicLink(email: "a@b.com", redirectURI: "myapp://auth") // "link_sent", always
// The email opens myapp://auth?fox_magic=…&fox_region=…; pass that URL to the same client:
let result = try await fox.handleRedirect(url)
```

`signInWithMagicLink(token:region:)` does the same by hand. Asking again keeps the verifier, so an
earlier link still works.

**On a web backend: keep the verifier yourself.** One client instance must not be shared by several
visitors with the stored verifier: they would all use the same one. Make a pair per visitor, keep
the verifier in that visitor's own server-side session, and use a client per request (a client also
holds the session of whoever signs in):

```swift
let pkce = FoxLoginClient.createPkce()
visitor["magic_verifier"] = pkce.verifier // the visitor's own server-side session
try await fox.sendMagicLink(email: "a@b.com", redirectURI: "https://your.app/auth/callback",
                            codeChallenge: pkce.challenge)

// On https://your.app/auth/callback, with the verifier from that session:
let result = try await fox.handleMagicLinkRedirect(url, codeVerifier: verifier)
```

These forms store nothing. `signInWithMagicLink` and `signInWithMagicLinkCode` take `codeVerifier:`
too.

**The email was opened on another device.** The person types the six-digit code from the email
where they asked for the link:

```swift
let result = try await fox.signInWithMagicLinkCode(email: "a@b.com", code: "123456")
```

`magic_link_not_started` (status 0, nothing is sent) means this client did not ask for a link, or
asked more than 15 minutes ago: send a new one. A wrong code is `invalid_code`.

**The link was opened somewhere else.** `handleRedirect` then throws `link_other_browser` (400).
Nobody is signed in and the link stays usable: tell the person to open it where they asked for it,
or to enter the code there. Both codes are in `FoxLoginErrorCode`.

### Social sign-in and the redirect handler

```swift
// socialProviders == ["google", "microsoft", "github", "apple"]; app.enabledProviders lists
// the ones that are on.
let state = UUID().uuidString
let startURL = try fox.oauthSignInURL(provider: "github", redirectURI: "myapp://auth", state: state)
// … open it in ASWebAuthenticationSession, then with the URL it returned to:
switch try await fox.handleRedirect(url, expectedState: state) {
case .completed(let result)?:                      // signed in (or .mfaRequired)
    print(result)
case .countryRequired(let ticket)?:
    try await fox.completeGoogleSignUp(ticket: ticket, country: "TR")
case .profileRequired(let ticket, let fields, let country)?:
    try await fox.completeGoogleSignUp(ticket: ticket, country: country ?? "TR",
                                       profile: ["username": "ada"]) // ask for `fields`
case .emailCodeRequired(let ticket, let region)?:  // the provider did not verify the email
    try await fox.startSocialEmailCode(ticket: ticket, region: region)  // emails a 6-digit code
    switch try await fox.finishSocialEmailCode(ticket: ticket, code: typedCode, region: region) {
    case .completed(let result): print(result)     // signed in (or .mfaRequired)
    case .countryRequired(let next):
        try await fox.completeGoogleSignUp(ticket: next, country: "TR", region: region)
    case .linkRequired(let next, let otherRegion): print(next, otherRegion as Any) // account elsewhere
    case .emailCodeRequired: break                 // not answered here
    }
case .socialLinkReady(let ticket, let region)?:    // see "Linked social accounts"
    _ = try await fox.finishSocialLink(ticket: ticket, region: region)
case nil:
    break                                          // not a Fox Login return
}
```

`handleRedirect` exchanges `fox_code` at the `fox_region` host, signs in with a `fox_magic`
link, and throws `FoxLoginError` for `fox_error` (message "The sign-in did not finish (…).",
`retryable` false for `access_denied` and `email_not_verified`). An unknown provider throws
`invalid_provider` (status 0) before anything is sent.

When the provider gave an email it has not verified, the return is `fox_status=email_code_required`
(`.emailCodeRequired`; native sign-in answers `NativeSignInResult.emailCodeRequired`). The
ticket lives 15 minutes; `startSocialEmailCode(ticket:region:)` emails a six-digit code to that
address (`SocialEmailCodeSent.email` is masked) and `finishSocialEmailCode(ticket:code:country:region:)`
signs in, linking an existing account with that email. Both go to the ticket's region
(`fox_region`). A wrong code throws `invalid_code`.

An Apple provider set up for the iOS app only has `AppConfig.ProviderState.nativeOnly` true:
use `signInWithIdToken(provider: "apple", …)`; the browser flow answers `apple_native_only`.

### Linked social accounts

```swift
let accounts = try await fox.listSocialAccounts()          // [SocialAccount]: provider, email, linkedAt, lastUsedAt
let start = try await fox.startSocialLink(provider: "github", redirectURI: "myapp://settings", state: state)
// open start.url (valid start.expiresIn seconds); the return URL carries fox_status=social_link_ready:
if case .socialLinkReady(let ticket, let region)? = try await fox.handleRedirect(url, expectedState: state) {
    _ = try await fox.finishSocialLink(ticket: ticket, region: region)
}
_ = try await fox.linkSocialNative(provider: "apple", idToken: idToken, nonce: nonce.raw) // no browser
try await fox.unlinkSocialAccount(provider: "github")
```

These need a recent sign-in: `403 reauthentication_required` (`details["factors"]`) means step
up and call again. `social_account_in_use` (409): that provider account belongs to another user;
`last_sign_in_method` (409): it is the account's only way to sign in.

### Hosted pages

Fox Login can serve the sign-in, sign-up and password-reset pages itself. Open one with PKCE
(S256) and a `state` you keep:

```swift
let pkce = FoxLoginClient.createPkce()          // keep pkce.verifier until the return
let state = UUID().uuidString
let pageURL = try fox.hostedSignInURL(redirectURI: "myapp://auth", state: state,
                                      codeChallenge: pkce.challenge, page: "sign-in") // or
                                      // "sign-up", "reset-password"; locale: "tr"
// … the page returns to myapp://auth?code=…&state=…&fox_region=…
if let result = try await fox.handleHostedRedirect(url, state: state,
                                                    codeVerifier: pkce.verifier,
                                                    redirectURI: "myapp://auth") {
    print(result)                               // .signedIn(user)
}

// Sign out on the hosted page (ends the session on the user's region host):
if let signOutURL = await fox.hostedSignOutURL(redirectURI: "myapp://signed-out") {
    // open it; on return (fox_status=signed_out or cancelled) call `await fox.signOut()`
}
```

`handleHostedRedirect` compares the returned `state` in constant time (a mismatch throws
`invalid_state` and sends nothing) and exchanges the code at `POST /v1/client/hosted/token` on
the `fox_region` host. `exchangeHostedCode(code:codeVerifier:redirectURI:region:)` does that by
hand. A refused code throws `invalid_grant`.

### Invitations

```swift
// The invitation email links to your app with fox_invitation=fit_…
let invite = try await fox.lookupInvitation(token: token) // changes nothing
// invite.email, invite.application.name, invite.inviterName, invite.password.required,
// invite.userFields (the fields to ask for), invite.labels
_ = try await fox.acceptInvitation(token: token, password: "secret12", name: "Ayşe")
```

Both go to the region in the token and follow one `wrong_region` answer. When
`app.signUpMode == "invitation_only"`, hide your sign-up form.

### Step-up

When your backend answers `403 step_up_required` before a sensitive action, the user proves who
they are again with their password or a two-factor code (exactly one of them):

```swift
let proof = try await fox.stepUp(password: "secret12") // or stepUp(code: "123456")
// proof.authTime, proof.amr (e.g. ["pwd"]), proof.mfa; the stored access token is replaced,
// so call your backend again with `try await fox.getToken()`.
```

### SMS two-factor

```swift
// The signed-in user (or, with mfaToken, a sign-in that returned .mfaSetupRequired):
try await fox.setupSmsMfa(phone: "+905321234567")      // "code_sent"
let on = try await fox.enableSmsMfa(code: "123456")    // on.phone; with mfaToken also on.user
try await fox.sendSmsMfaCode()                         // fresh code before stepUp / removal
try await fox.removeSmsMfa(code: "123456")

// During sign-in, when .mfaRequired lists "sms":
try await fox.sendMfaSmsCode(mfaToken: mfaToken)
let user = try await fox.verifyMfa(mfaToken: mfaToken, code: "123456", factor: "sms")
```

### Passkeys

The SDK talks to Fox Login; the passkey prompt itself is Apple's `AuthenticationServices`.
`PasskeyChallenge` builds the `ASAuthorizationController` requests from the server's options
(`registrationRequest()`, `assertionRequest()`), and `PasskeyCredential.from(_:)` turns the
answer into the credential JSON the `finish…` calls take. `options` is the whole
`{"publicKey": …}`; `publicKey` and `requestJson` are the inner options, for other passkey APIs.

Allow the app first: in the dashboard (Login settings › Passkeys) choose Apple and add the app's
Team ID and bundle ID (`passkeys.apple_apps`), publish the
`https://<rp_id>/.well-known/apple-app-site-association` that
`GET /v1/applications/{app_id}/passkeys/app-links` gives, and add the associated domain
`webcredentials:<rp_id>` to the app (Signing & Capabilities › Associated Domains). The relying
party id is `app.passkeys?.rpId`.

```swift
import AuthenticationServices

// Add a passkey (signed in):
let challenge = try await fox.startPasskeyRegistration()
let request = challenge.registrationRequest()!          // ASAuthorizationController(authorizationRequests: [request])
// In ASAuthorizationControllerDelegate.authorizationController(controller:didCompleteWithAuthorization:):
//   let created = authorization.credential as! ASAuthorizationPlatformPublicKeyCredentialRegistration
let passkey = try await fox.finishPasskeyRegistration(passkeyToken: challenge.passkeyToken,
                                                      credential: PasskeyCredential.from(created)!,
                                                      name: "iPhone")
let all = try await fox.listPasskeys()
_ = try await fox.renamePasskey(id: passkey.id, name: "Work phone")
try await fox.deletePasskey(id: passkey.id)

// Sign in with a passkey (no email needed):
let login = try await fox.startPasskeySignIn()
let get = login.assertionRequest()!
//   let got = authorization.credential as! ASAuthorizationPlatformPublicKeyCredentialAssertion
let result = try await fox.finishPasskeySignIn(passkeyToken: login.passkeyToken,
                                               credential: PasskeyCredential.from(got)!)

// As the second factor, when .mfaRequired lists "passkey":
let step = try await fox.startPasskeyMfa(mfaToken: mfaToken)   // step.assertionRequest()
let user = try await fox.finishPasskeyMfa(mfaToken: mfaToken, passkeyToken: step.passkeyToken,
                                          credential: PasskeyCredential.from(got)!)
```

### Application settings

`getAppConfig()` also says which of these the application uses: `signIn.magicLink`,
`signIn.username`, `enabledProviders`, `signUpMode` (`public` or `invitation_only`),
`passwordResetMethod` (`code` or `link`) and `passkeys` (`enabled`, `rpId`). Older servers leave
them out; the computed values then fall back to `public`, `code`, and Google as the only possible provider.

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

`FoxLoginErrorCode` names the codes of identifiers and requirements: `strongFactorRequired`
(403, `details["factors"]`), `linkStale` (410), `requirementsPending` (403), `identifierTaken`,
`identifierChange2faRequired`, `identifierChangeRequired` (Management API), `lastIdentifier`,
`requiredIdentifier` (409), `identifiersFrozen` (423), `labelsNotAllowed` (400),
`missingIdentifier` (400), `planLimit`
(402), `customFieldNotDeletable` (422), `invalidPhone`, `invalidUsername`.

### Hosts and paths (discovery)

The SDK does not hard-code where an operation lives. On first use it reads the deployment's
discovery document, `GET /.well-known/foxlogin-configuration` (from the host of the publishable
key's region, or `discoveryURL`), and sends every call where the document says: the host of each
region and the method and path of each operation. An app that is never updated still reaches
regions and paths Fox Login adds or moves later.

- The document is kept in memory and in the session storage, used for its `max-age` (300 s),
  then revalidated in the background with `If-None-Match` (a `304` keeps the copy).
- When it cannot be read (network, `5xx`, an unknown format version, a host that fails the check
  below), calls go on with the last good copy, and without one with the built-in defaults
  (`https://<region>.auth.foxlogin.app` and the paths of this release). A failed read is retried
  after 30 seconds, not on every call.
- Every host of the document (Management API, region hosts, key sets) must be `https` on
  `foxlogin.app` or a name under it; otherwise the whole document is ignored, so a tampered
  document cannot send tokens elsewhere. Widen this only explicitly: `allowedHosts`
  (`"auth.example.com"` admits it and the names under it over `https`; `"http://localhost"`),
  or the hosts you pass as `baseURL`, `discoveryURL` and `regionHosts`. `http` is accepted only
  for `localhost` and `127.0.0.1`.
- A region the document lists with a status other than `active` gets no new sign-ups; existing
  sessions there keep working.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and
  `FoxLoginClient` (without `baseURL` / `discoveryURL`) reads the discovery document there, trusts
  that host and takes the region hosts from the document; `FoxTokenVerifier` (without
  `discoveryURL`, and when `verify` gets no `issuer` / `jwksURLs`) reads the issuer and key sets
  from it. It is read through `ProcessInfo.processInfo.environment` (macOS, Linux servers, or an
  Xcode scheme's environment); an installed iOS app normally has no such variable, so pass
  `discoveryURL` there. Explicit options win over the variable; this package has no management
  client.

```swift
let fox = try FoxLoginClient(
    publishableKey: "pk_live_eu_x",
    discoveryURL: URL(string: "https://eu.auth.example.com")!, // optional
    allowedHosts: ["auth.example.com"]                         // self-hosting only
)
```

Any operation of the document, also one newer than this package, is reachable by its
`operationId` with the same headers, access token, region rules and errors as the typed methods:

```swift
let sessions = try await fox.request("client.sessions.list")
try await fox.request("client.sessions.revoke", params: ["session_id": id])
let page = try await fox.operationURL("hosted.sign_in", query: ["state": state]) // pages to open
```

`request` throws `unknown_operation` for a name it cannot find, `invalid_request` for a missing
path parameter and `operation_not_callable` for an operation that is not an end-user API call
(hosted pages: `operationURL`; Management API and provider callbacks). `refreshDiscovery()`
reads the document now.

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

## Server-side token verification

The separate `FoxLoginServer` product verifies Fox Login session tokens on a Swift server
(Vapor, Hummingbird, ...). Apps that import only `FoxLogin` do not ship it.

```swift
import FoxLogin        // FoxLoginError, JSONValue
import FoxLoginServer

let verifier = FoxTokenVerifier() // one per process: it caches the key set

func currentUser(_ authorization: String?) async throws -> FoxSessionClaims {
    let token = authorization.map { String($0.dropFirst("Bearer ".count)) } ?? ""
    let claims = try await verifier.verify(token, applicationId: "app_123")
    // claims.sub is the user id; claims.rgn, claims.labels, claims.amr, claims.mfa, ...
    return claims
}

// Before a sensitive action: a sign-in within 5 minutes, with a second factor.
try FoxTokenVerifier.requireFreshAuth(claims, maxAge: 300, mfa: true) // throws step_up_required (403)
```

- Keys come from `https://api.foxlogin.app/.well-known/jwks.json` (parameter `jwksURLs`),
  cached for an hour; a token naming an unknown `kid` fetches the set again, at most every 30
  seconds. `keys: [kid: try .ed25519(raw)]` uses fixed keys instead.
- Algorithms: **EdDSA** (Ed25519) and **ML-DSA-44** (FIPS 204, RFC 9964: JWK `kty: "AKP"`,
  `alg: "ML-DSA-44"`, key in `pub`; pure ML-DSA with an empty context over
  `base64url(header).base64url(payload)`). The key named by the token's `kid` decides the
  algorithm: a token whose `alg` differs from its key's is refused, and so is every other `alg`
  (`none`, `HS256`, `RS256`, ...). `algorithm: "ML-DSA-44"` also refuses tokens of the other
  algorithm for an application that signs with ML-DSA-44 only.
- Ed25519 is checked with CryptoKit / swift-crypto. CryptoKit and swift-crypto have ML-DSA-65
  and ML-DSA-87 but not ML-DSA-44, so ML-DSA-44 is checked with a vendored copy of
  [mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0 (portable C, Apache-2.0
  OR ISC OR MIT; `Sources/CFoxMLDSA`, see `mldsa-native/VENDORED.md`), tested with the RFC 9964
  example and a BouncyCastle-made signature. No signature check is ever skipped.
- Then `iss` (`https://api.foxlogin.app`), `exp` and `nbf` (60 s leeway), `sub` and, when given,
  `applicationId` (`wrong_application`). Failures throw `FoxLoginError` with status 401 and code
  `invalid_token`; a key set that cannot be fetched gives `jwks_fetch_failed`.
- A restricted token of a sign-in that still has requirements (a non-empty `req` claim) is
  never a signed-in user: `verify` throws `requirements_pending` (403,
  `details["requirements"]`).
- `email` / `emailVerified` are `nil` for a user without an email; with identifier claims on,
  `phoneNumber`, `phoneNumberVerified` and `preferredUsername` are set.
- Verification uses only public keys. Secret keys (`sk_live_…`) and organization API keys
  (`fk_live_…`) are server-only: never put them in an iOS or macOS app.
- Always verify locally. The Management API's `POST /v1/applications/{appId}/tokens/verify`
  (API key with `users:read`, server only; refused with `secret_key_in_browser` from a browser
  or app) is a fallback for platforms that cannot check an algorithm themselves; this package
  checks both, so it does not wrap that call. Like local verification, it does not check session
  revocation.

## SwiftUI

Add the `FoxLoginSwiftUI` product (only apps that import it build it):

```swift
import FoxLoginFrontend
import FoxLoginSwiftUI
import SwiftUI

@main struct MyApp: App {
    let fox = try! FoxLoginFrontend(publishableKey: "pk_live_eu_...")
    var body: some Scene { WindowGroup { ContentView().foxLogin(fox) } }
}

struct ContentView: View {
    @EnvironmentObject var auth: FoxAuthModel
    var body: some View {
        SignedIn { Text("Hello \(auth.user?.username ?? "")") }
        SignedOut { SignInView() }
    }
}
```

`FoxAuthModel` has `status` (`.loading` until the stored session has been read, then
`.signedIn` / `.signedOut`), `user`, `isLoaded`, `isSignedIn`, `getToken()` and `signOut()`,
and follows the client's `changes()`.

## Vapor middleware

Add the `FoxLoginVapor` product. Vapor is a dependency of that product only: SwiftPM fetches and
builds it only for packages that use `FoxLoginVapor`.

```swift
import FoxLoginServer
import FoxLoginVapor
import Vapor

let auth = FoxRequestAuth(applicationId: "app_123")
let api = app.grouped(FoxAuthMiddleware(auth))          // 401 without a valid token
api.get("me") { req in try req.foxUser().sub }
api.grouped(FoxRoleMiddleware("admin")).get("admin") { _ in "hi" }   // 403 without the role
app.grouped(FoxAuthMiddleware(auth, optional: true)).get("feed") { req in
    req.foxUserIfSignedIn?.sub ?? "guest"
}
```

The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie
(`cookieName: nil` reads the header only). Errors are answered as
`{"error": {"code", "message"}}`: `401 signed_out`, `401 invalid_token`,
`401 wrong_application`, `403 requirements_pending`, `403 forbidden`, `503` when the key set
cannot be read. A role is a value of the user's `roles` (or `role`) label, set by your backend
with the Management API (`claims.hasRole("admin")`).

For another framework (Hummingbird, ...), `FoxRequestAuth` in `FoxLoginServer` does the same
without Vapor: `try await auth.authenticate(authorization: header, cookie: cookieHeader)`.

## For AI agents

An AI agent can open a Fox Login account by itself: start with the MCP server at
`https://api.foxlogin.app/mcp` (tool `create_account`, no key needed). A person claims the
organization later from the dashboard. This SDK adds nothing for that.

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

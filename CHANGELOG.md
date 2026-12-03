## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInURL(redirectURI:state:country:)`,
  `parseGoogleRedirect(_:expectedState:)` (reads `fox_code`, `fox_status=country_required` +
  `fox_ticket` or `fox_error`, and checks the state), `exchangeGoogleCode(_:)` (resolves to
  `.signedIn` or `.mfaRequired`) and `completeGoogleSignUp(ticket:country:)`. Works the same with
  Fox Login's Google app and with an application's own Google app.
- `getAppConfig()` returns an `AppConfig` with the application's sign-in methods, providers and
  user fields (`fieldMode(_:)`); `signUp` takes `profile` with the values of those fields and
  `FoxUser.profile` holds them. `JSONValue` accepts literals (`["username": "ayse"]`).
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `details["field"]` names the field.

## 0.3.0

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now
  resolve to `SignInResult`, a `Sendable` enum with associated values: `.signedIn(FoxUser)` or
  `.mfaRequired(mfaToken: String)`.
- `verifyMfa(mfaToken:code:)` completes a sign-in for users with two-factor authentication.
- `sendSignInCode(email:)` / `signInWithCode(email:code:)` (passwordless sign-in with an
  emailed code) and `startPasswordReset(email:)` / `confirmPasswordReset(email:code:password:)`.

## 0.1.0

- Initial release: `FoxLoginClient` actor with `signUp`, `verifySignUp`, `signIn`, `refresh`,
  `signOut` and `getToken`.
- Region resolved from the publishable key (`pk_live_<region>_…`), with a `baseURL` override.
- Single-flight token refresh shared by concurrent `getToken()` callers, via a stored `Task`.
- `changes()` returns an `AsyncStream<AuthState>` (`.signedIn` / `.signedOut`).
- Pluggable `SessionStorage`: `MemorySessionStorage` (default) and `KeychainSessionStorage`
  (Apple platforms only).
- Injectable `FoxLoginTransport` (defaults to `URLSessionTransport`) for offline tests.
- `FoxLoginError` with `status`, `code`, `message`, `retryable`, `retryAfter`, `region`,
  `details`.

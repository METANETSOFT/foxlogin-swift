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

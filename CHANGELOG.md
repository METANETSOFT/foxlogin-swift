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

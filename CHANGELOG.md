## 0.9.0 — 2026-12-04

Covers the Fox Login JS SDK 0.7.0–0.9.0 (this SDK skipped 0.7.0 and 0.8.0).

- Two-factor: `setupTotp(mfaToken:)` → `TotpSetup` (`secret`, `otpauthURL`),
  `enableTotp(code:mfaToken:)` → `TotpEnabled` (`recoveryCodes`, `user`) and
  `disableTotp(code:)`. **Breaking:** `SignInResult` gains `.mfaSetupRequired(mfaToken:)`
  (application policy "required"); `setupTotp(mfaToken:)` and `enableTotp(code:mfaToken:)`
  then finish the sign-in and store the session. `recoveryCodes` is empty when the
  application turned them off.
- Google: **Breaking:** `GoogleRedirect` gains `.profileRequired(ticket:fields:country:state:)`
  (`fox_status=profile_required`, `fox_fields`, `fox_country`) when the application requires
  fields Google does not give. `completeGoogleSignUp(ticket:country:profile:)` takes `profile`,
  `country` is optional, and a malformed `profile["phone"]` throws `invalid_field` before
  sending.
- `checkIp()` → `IpCheck` (`country`, `signUpAllowed`, `signInAllowed`, `ipCheck`): the
  visitor's IP country and whether the application allows sign-up and sign-in from there. The
  server refuses with `ip_country_not_allowed` (403).
- `sendSmsCode(phone:)` and `signInWithSms(phone:code:)`: passwordless sign-in with an SMS
  code, sent to the region of the user with that phone number (`/v1/client/locate` by phone).
  A number that is not international throws `invalid_field` before sending.

## 0.6.0 — 2026-12-04

This SDK skipped 0.5.0; its profile calls ship here.

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (and retries once at the region a `wrong_region` answer names); `signIn`, email
  codes and password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile
  calls go to the session's region; Google codes are exchanged at `fox_region`. New
  `regionForCountry(_:)`, the `regionHosts` init parameter and `AppConfig.regions`.
  `getAppConfig()` is cached (a failed fetch is not).
- **Breaking:** `GoogleRedirect.code` carries the region: `.code(code, state:, region:)`; pass it
  to `exchangeGoogleCode(_:region:)`.
- `isValidEmail(_:)`, `isValidPhone(_:)`, `normalizePhone(_:)`, `isValidUsername(_:)`
  (international phone numbers with the country code) and
  `checkAvailability(field:value:)` for usernames and phone numbers. `signUp` rejects a
  malformed email (`invalid_email`) or phone (`invalid_field`) before sending.
- `getProfile()` and `updateProfile(name:profile:)`: the signed-in user reads and changes their
  own details (only fields the application marks "user can edit"); the stored user is updated
  and `changes()` fires.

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

## 1.12.1 — 24 December 2026

Fixes sign-in links (magic links). Nothing breaks: existing code compiles and runs unchanged.

Fixed:

- Magic-link sign-in failed with `400 invalid_code_challenge` in 1.12.0 and earlier, because the
  SDK did not send the PKCE challenge the server requires. `sendMagicLink(email:redirectURI:)` now
  makes a verifier, keeps it in the client's session storage for 15 minutes and sends its
  challenge; `signInWithMagicLink(token:region:)`, `handleMagicLinkRedirect(_:)` and
  `handleRedirect(_:expectedState:)` send the verifier. Existing calls work without a change when
  the same client, or one with the same storage, asks for the link and handles the return.

New:

- `signInWithMagicLinkCode(email:code:)`: sign in with the six-digit code from the same email when
  it was opened on another device.
- For web backends that keep the verifier per visitor:
  `sendMagicLink(email:redirectURI:codeChallenge:)`,
  `signInWithMagicLink(token:region:codeVerifier:)`,
  `signInWithMagicLinkCode(email:code:codeVerifier:)` and
  `handleMagicLinkRedirect(_:codeVerifier:)`. `Pkce` and `createPkce()` now come with
  `import FoxLoginMagicLink` too, not only with `FoxLoginHosted`.
- `FoxLoginErrorCode.linkOtherBrowser` (`link_other_browser`): the link was opened where it was not
  asked for. Nobody is signed in and the link stays usable.
  `FoxLoginErrorCode.magicLinkNotStarted` (`magic_link_not_started`): this client has no live
  verifier.

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `googleSignInURL` / `oauthSignInURL` always send `state` and an S256 `code_challenge`. The SDK
  makes them (or takes your `state`), keeps them 15 minutes in memory, and the redirect handlers
  check `state` and send the verifier. `startSocialLink` keeps its `state` the same way.
- **Behaviour change:** a provider return that cannot be checked throws `invalid_state`, also
  after the app was restarted. To survive that, keep `state` and the verifier yourself
  (`createPkce()`) and pass `codeChallenge`, then `expectedState` and `codeVerifier`.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Everything since 0.11.0-beta.1, the first stable release since 0.9.0: native sign-in (Sign in
with Apple, Google ID tokens), social account linking and email codes for unverified social
addresses, passkeys in iPhone, iPad and Mac apps, identifier changes with a strong factor,
flexible sign-in identifiers (email, phone or username), the `FoxLoginSwiftUI` and
`FoxLoginVapor` products with `FoxRequestAuth`, frontend/server products, and the security fix
fox-operations#3960 (`applicationId` required by default). Guest sign-up is removed.

Server numbers in ids (`usr_eu1_…`), and the version constant:

- Newer servers put their number after the region in user ids (`usr_eu1_…` = server 1 of
  region `eu`). The region is the leading lowercase letters; trailing digits are ignored, so
  `usr_eu1_…`, `prt_eu1_…`, `fit_eu1_…` and `pk_live_eu1_…` route to region `EU`
  (`https://eu.auth.foxlogin.app`), exactly like the older `usr_eu_…`. Earlier versions did not
  recognise such an id and fell back to the `rgn` claim or the entry host.
- `foxLoginVersion` (`FoxLoginFrontend`): this SDK's version, `"0.12.0"`.

Social accounts and unverified social emails (`FoxLoginSocial`):

- An email the provider did not verify now asks for a code instead of failing: the return
  carries `fox_status=email_code_required` with `fox_ticket` and `fox_region`
  (`GoogleRedirect.emailCodeRequired(ticket:region:state:)`,
  `RedirectResult.emailCodeRequired(ticket:region:)`), and native sign-in answers
  `NativeSignInResult.emailCodeRequired(ticket:region:)`. New
  `startSocialEmailCode(ticket:region:)` (`POST /v1/client/oauth/email_code/start`, operation
  `client.oauth.email_code.start`, returns `SocialEmailCodeSent`) and
  `finishSocialEmailCode(ticket:code:country:region:)` (`POST /v1/client/oauth/email_code`,
  operation `client.oauth.email_code`, returns `NativeSignInResult`), both at the ticket's region.
- `completeGoogleSignUp` takes an optional `region:` (the ticket's region).
- Linking while signed in (Bearer; `403 reauthentication_required` means step up and retry):
  `listSocialAccounts()` (`GET /v1/client/social_accounts`) → `[SocialAccount]`,
  `startSocialLink(provider:redirectURI:state:)` → `SocialLinkStart` (`url`, `expiresIn`),
  `finishSocialLink(ticket:region:)` for the new return `fox_status=social_link_ready`
  (`GoogleRedirect.socialLinkReady`, `RedirectResult.socialLinkReady`),
  `linkSocialNative(provider:idToken:nonce:)` and `unlinkSocialAccount(provider:)`
  (operations `client.social_accounts.list|start|finish|native|delete`).
- `AppConfig.ProviderState.nativeOnly` (`native_only`, `false` when not sent): Apple works only
  through native sign-in. `ProviderState` gets a public `init(enabled:nativeOnly:)`.
- `FoxLoginErrorCode.usernameReserved`, `.socialAccountInUse`, `.lastSignInMethod`,
  `.appleNativeOnly`, `.emailCodeRequired`.
- **Breaking** for exhaustive `switch`es: the new cases of `GoogleRedirect`, `RedirectResult`
  and `NativeSignInResult`.

Removed: guest sign-up.

- **Breaking**: `signUpAsGuest(country:)` is gone (the server no longer has
  `POST /v1/client/sign_up/guest`, operation `client.sign_up.guest`), and so are
  `AppConfig.IdentifierSettings.guest` (and the `guest:` argument of its initializer) and
  `FoxLoginErrorCode.guestDisabled` (`guest_disabled`). A guest is now an ordinary username
  account your server creates with the secret key through the Management API `users.create`
  (`POST /v1/applications/{app_id}/users`, body `{username, password, country}`, no email or
  phone); the app then signs in with the username and password. An `identifiers.guest` key
  from older servers is ignored, and `"guest"` stays a readable `Identifier.source` of older
  accounts.

Native sign-in (Sign in with Apple, Google account tokens):

- `signInWithIdToken(provider:idToken:nonce:country:profile:name:)` in `FoxLoginSocial`
  (`POST /v1/client/oauth/native`, operation `client.oauth.native`): signs in with the
  identity token of Sign in with Apple (`ASAuthorizationAppleIDProvider`) or a Google ID
  token, without a browser. Returns `NativeSignInResult.completed` (the usual
  `SignInResult`), `.countryRequired` (finish with `completeGoogleSignUp`) or
  `.linkRequired` (ticket, region).
- `NativeNonce.create()` (`raw` for Fox Login, `hashed` = SHA-256 hex for
  `ASAuthorizationAppleIDRequest.nonce`) and `NativeNonce.sha256Hex(_:)`.
  `FoxLoginSocial` now depends on swift-crypto (SHA-256), like `FoxLoginHosted`.

### Security fix (fox-operations#3960): `applicationId` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`FoxTokenVerifier.verify` only compared the token's application when a caller explicitly
passed `applicationId`; the default accepted *any* application's token. A free account
could mint a token on its own application, set labels like `{"role": "admin"}` or a spoofed
`email`/`emailVerified`, and a victim backend that forgot to pass `applicationId` would
accept it: privilege escalation / account takeover across tenants. Fox Login's own servers
were not affected.

Breaking changes:

- `FoxTokenVerifier.verify` now throws `FoxLoginError` with code
  `FoxLoginErrorCode.missingApplicationId` (401) by default unless the caller passes
  `applicationId:` (recommended) or explicitly opts out with `multiApp: true` for a backend
  that deliberately serves more than one of its own applications and checks the token's
  `app`/`aud` claim itself.
- `FoxSessionClaims` has a new `aud: String?` field identifying the application; `verify`
  checks `aud`, falling back to the legacy `app` claim for tokens signed before this change.

Identifier changes need a strong factor, no code to the old value:

- An end user's email or phone add / change now has the steps `factor` then `new_code`; a
  delete or a username add / change has `factor` only. The server no longer sends a code to
  the old value (`old_code` step).
- `submitOldCode(changeId:code:)` is deprecated (`@available(*, deprecated)`); it still works,
  but only changes started before 2026-12-15 carry an `old_code` step.
- `updateProfile` changing `phone`, `username` or `email` now throws
  `409 identifier_change_2fa_required` (`FoxLoginErrorCode.identifierChange2faRequired`,
  `FoxLoginError.isIdentifierChange2faRequired`; `details`: `field`, `factors`, `steps`).
  `identifier_change_required` stays the Management API code (owner / admin, no 2FA).

Framework integrations, each a separate product (an app that does not import it does not build
it):

- `FoxLoginSwiftUI`: `.foxLogin(_:)` / `.foxLogin(model:)`, `FoxAuthModel` (`ObservableObject`:
  `status`, `user`, `isLoaded`, `isSignedIn`, `getToken()`, `signOut()`), `SignedIn` /
  `SignedOut` views, `FoxAuthSnapshot` / `FoxAuthStatus`. The views compile where SwiftUI exists.
- `FoxLoginVapor`: `FoxAuthMiddleware` (required or `optional:`), `FoxRoleMiddleware`,
  `req.foxUser()` / `req.foxUserIfSignedIn`, `FoxAuthError`. Vapor is a package dependency used
  only by this product.
- `FoxLoginServer`: `FoxRequestAuth` (a request's token from `Authorization: Bearer`, else the
  `foxlogin_token` cookie, verified; `401 signed_out`, `503` when the key set cannot be read),
  `FoxSessionClaims.hasRole(_:)` (`roles` / `role` label), `foxLoginDefaultCookie`.


Flexible sign-in identifiers (email, phone or username; email may be missing):

Breaking changes:

- `FoxUser.email` is now `String?` (`nil` for an account without an email); the memberwise
  `FoxUser.init` takes `email: String?`.
- `SignInResult` has a new case `.requirements(SignInRequirements)`: a right sign-in whose
  account still owes data, a verified identifier or a second factor. Exhaustive `switch`es need
  the new case. Nothing is stored as signed in for it.
- `verifyMfa` / `finishPasskeyMfa` throw `requirements_pending` (403) instead of storing a
  restricted token; `enableTotp` / `enableSmsMfa` with an MFA token return `user == nil` then.
- `updateProfile` can no longer change `phone`, `username` or `email` (server:
  `409 identifier_change_2fa_required`); use the identifier change flow.
- End users can't pick labels at sign-up (server: `400 labels_not_allowed`); set labels from
  your backend with the secret key. The app info no longer has `label_groups`.
- `FoxTokenVerifier.verify` refuses a token with a non-empty `req` claim with
  `requirements_pending` (403).

Additions:

- `FoxUser`: `phone`, `phoneVerified`, `username`, `identifiers` (`FoxIdentifier`: id, kind,
  value, verified, verifiedAt, primary, source, state), `frozen`, `identifierChange`.
- `AppConfig.identifiers` (`IdentifierSettings`: email / phone / username modes, `guest`,
  `defaultCallingCode`), `identifierMode(_:)`, `signIn.sms`; field mode `on` reads as
  `optional`, `email` is a field key; `CustomField.offSince`.
- `signUp(SignUpInput)` → `SignUpOutcome` (`.verificationSent(channel:)` or `.completed`),
  `verifySignUp(_:code:)`, `startSignUp(_:country:)`, `checkSignUpCode(_:code:)`,
  `completeSignUp(_:code:password:username:name:profile:country:)` with
  `FoxIdentifierInput` (`.email`, `.phone`, `.username`, `.identifier`).
- `signUpAsGuest(country:)`, `sendSignInCode(identifier:)`, `verifySignInCode(identifier:code:)`,
  `startPasswordReset(_:redirectURL:)`, `confirmPasswordReset(_:code:password:)`,
  `locate(_:)`, public `hostForIdentifier(_:)` and `identifierKind(_:)`.
- Requirements: `requirementsToken`, `completeRequirements()`; `getProfile` / `updateProfile`
  work with the requirements token.
- Identifier management: `listIdentifiers()`, `startIdentifierChange(action:kind:identifierId:value:)`,
  `submitOldCode`, `passkeyOptionsForChange`, `submitFactor` (`IdentifierFactor`: TOTP,
  recovery code, passkey), `confirmIdentifierChange`, `resendIdentifierChangeCode`,
  `cancelIdentifierChange`, `makeIdentifierPrimary`, `disputeIdentifierChange(token:)`,
  `restoreIdentifierDispute(disputeId:factor:)`.
- `FoxLoginErrorCode` constants (`strong_factor_required`, `link_stale`,
  `requirements_pending`, `identifier_taken`, `identifier_change_required`, `last_identifier`,
  `required_identifier`, `identifiers_frozen`, `labels_not_allowed`, `guest_disabled`,
  `missing_identifier`, `plan_limit`, `custom_field_not_deletable`, `invalid_phone`,
  `invalid_username`); `FoxLoginError.isRequirementsPending`, `isStrongFactorRequired`,
  `requiredFactors`.
- `FoxSessionClaims`: `phoneNumber`, `phoneNumberVerified`, `preferredUsername`,
  `requirements`.
- Not in this package (no secret-key client): management `createUser` / identifier endpoints /
  `setLabels` / `links.verify`.

Frontend and server entry points (SDK spec "Frontend and server split"):

- New product `FoxLoginFrontend` with the core actor `FoxLoginFrontend` (configuration, sign-up
  incl. steps, password and email-code sign-in, password reset, `verifyMfa`, tokens, profile,
  own sessions, sign-out, `locate`, availability and IP checks, discovery). It does not depend
  on swift-crypto.
- One product per feature, extension methods on `FoxLoginFrontend` that are not linked when not
  imported: `FoxLoginSocial`, `FoxLoginMagicLink`, `FoxLoginPasskeys`, `FoxLoginMfa`,
  `FoxLoginSms`, `FoxLoginHosted`, `FoxLoginInvitations`.
- `handleSocialRedirect(_:expectedState:)` (social returns only) and
  `handleMagicLinkRedirect(_:)` (sign-in links only); `handleRedirect` of `FoxLogin` reads both.
- `FoxLogin` stays the all-in-one import: it re-exports the core and every feature, and
  `FoxLoginClient` is now a type alias of `FoxLoginFrontend` with the same methods.
- `FoxLoginServer` (token verification) now depends on `FoxLoginFrontend` only, not on the
  feature products.

- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for `FoxLoginClient`
  (region hosts then come from the document) and `FoxTokenVerifier` (issuer and key sets).
  Explicit `baseURL` / `discoveryURL` options, and `issuer` / `jwksURLs` given to `verify`, win.
  New: `foxLoginBaseURLFromEnvironment()`, `FoxTokenVerifier(discoveryURL:)`,
  `DiscoveryDocument.parse(_:)` and `namesOnlyTrustedHosts(trusting:allowedHosts:)` are public;
  `verify`'s `jwksURLs` and `issuer` are now optional (default from the document, else the
  built-ins).

Passkeys in iPhone, iPad and Mac apps:

- `PasskeyChallenge.registrationRequest()` and `assertionRequest()` build the
  `ASAuthorizationPlatformPublicKeyCredentialProvider` requests from the server's options
  (domain, challenge, user, allowed and excluded credentials, user verification), and
  `PasskeyCredential.from(_:)` turns the registration or assertion into the credential JSON the
  `finish…` calls take (`PasskeyCredential.registration(…)` / `assertion(…)` from raw values).
  These are under `#if canImport(AuthenticationServices)`.
- `PasskeyChallenge.publicKey` and `requestJson`: the inner `publicKey` options, plus
  `relyingPartyID`, `challengeData`, `userID`, `userName`, `allowedCredentialIDs`,
  `excludedCredentialIDs` and `userVerification`.
- README: how to allow the app (`passkeys.apple_apps`, apple-app-site-association,
  `webcredentials:<rp_id>`).

SDK contract 0.11, client additions:

- `signIn(identifier:password:)` sends `{identifier, password}`: the email, or the username where
  the application's `sign_in.username` is on. An identifier without `@` is located by username
  (`POST /v1/client/locate` with `{username}`) when that is on, so the sign-in goes to the
  user's region. `signIn(email:password:)` is unchanged and keeps sending `email`.
- `locate(username:)` returns the user's region and host (`LocatedRegion`).
- `AppConfig.SignInMethods.username` exposes `sign_in.username` from the app info (`nil` on
  older servers).
- New error codes are passed through as `FoxLoginError.code` (`username_field_off`,
  `secret_key_in_browser`, ...). The management additions of 0.11 (`tokens.verify`,
  `token_alg`, `sign_in.username` on update, `claimLink`) are not in this package: it has no
  management client, and `FoxTokenVerifier` verifies both EdDSA and ML-DSA-44 locally.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp`.

- New product `FoxLoginServer` (server side only; `FoxLogin` is unchanged): `FoxTokenVerifier`
  verifies Fox Login session tokens (SDK contract 0.10, section 2) signed with **EdDSA**
  (Ed25519) or **ML-DSA-44** (FIPS 204, RFC 9964; JWK `kty: "AKP"`, `alg: "ML-DSA-44"`, `pub`).
  The key picked by the token's `kid` decides the algorithm; `none`, `HS256`, `RS256` and every
  other `alg` is refused. Checks `iss`, `exp`/`nbf` (60 s leeway), `sub` and optionally the
  application (`wrong_application`). Key sets are cached for an hour; an unknown `kid`
  refetches at most every 30 seconds. Also `FoxVerificationKey`, `FoxSessionClaims`,
  `FoxTokenVerifier.parseJWKSKeys` and `FoxTokenVerifier.requireFreshAuth`
  (`step_up_required`).
- Ed25519 uses CryptoKit / swift-crypto. ML-DSA-44 uses a vendored, unedited copy of
  mldsa-native v2.1.0 (portable C, Apache-2.0 OR ISC OR MIT) in the new C target `CFoxMLDSA`,
  with its license and an origin note: CryptoKit and swift-crypto offer only ML-DSA-65 and
  ML-DSA-87. Tested with the RFC 9964 example the other SDKs use, the example's seed-to-key
  derivation, and a signature made by BouncyCastle 1.87.

## 0.11.0-beta.1 — 2026-12-11

SDK contract 0.11: hosts and paths come from the discovery document. Pre-release.

- On first use the client reads `GET /.well-known/foxlogin-configuration` (from the entry host,
  or the new `discoveryURL` option) and sends every call where it says: region hosts, and the
  method and path of every operation (`operationId`). A region or path added after this release
  is used without an update. The account's region (calls after sign-in) is looked up in the
  document's `regions`.
- Cached in memory and in the session storage for its `max-age`; then served from the copy and
  revalidated in the background with `If-None-Match` (`304` keeps it). A failed read never fails
  a call: the last good copy is used, then the built-in defaults; a failure is retried after
  30 seconds. `refreshDiscovery()` reads it now.
- Host check: a document naming a host that is not `https` under `foxlogin.app` is ignored.
  New option `allowedHosts`; the hosts of `baseURL`, `discoveryURL` and `regionHosts` are
  trusted too. `http` only for `localhost` / `127.0.0.1`, and only when named.
- New `request(_:params:query:body:)`: any operation by name, with the typed methods' headers,
  access token, region rules and errors (`unknown_operation`, `operation_not_callable`,
  `invalid_request` for a missing path parameter). New `operationURL(_:params:query:)` for pages
  the browser opens.
- A region the document lists with a status other than `active` gets no new sign-ups.
- `oauthSignInURL`, `hostedSignInURL` and `hostedSignOutURL` take their paths from the document
  copy in memory (the built-in paths before the first read).

## 0.10.0-beta.1 — 2026-12-10

Client parts of SDK contract 0.10 (Fox Login JS SDK 0.10). Pre-release. Not compiled or tested
locally (no Swift toolchain on the build machine); CI builds and tests it on Linux and macOS.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `baseURL` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `accountHost()`: that host, for your own calls with the access token.
- Sign-up in steps: `startSignUp(email:country:)` (region of the country, follows one
  `wrong_region`), `checkSignUpCode(email:code:)` and `completeSignUp(email:code:password:name:profile:)`.
- Password reset by link: `startPasswordReset(email:redirectURL:)` returns the status
  (`code_sent` or `link_sent`; `@discardableResult`), `checkPasswordResetLink(token:)` and
  `confirmPasswordResetLink(token:password:)` at the region in the `prt_…` token.
- `stepUp(password:code:)` → `StepUpResult` (`authTime`, `amr`, `mfa`): replaces the stored access
  token, keeps the refresh token.
- Invitations: `lookupInvitation(token:)` → `InvitationInfo` and
  `acceptInvitation(token:password:name:profile:)` at the region in the `fit_…` token, following
  one `wrong_region`. Invitation labels are `JSONValue` (a string or a list of strings).
- Social providers: `oauthSignInURL(provider:redirectURI:state:country:)` for `google`,
  `microsoft`, `github` and `apple` (`socialProviders`; anything else throws `invalid_provider`);
  `googleSignInURL` stays. `handleRedirect(_:expectedState:)` → `RedirectResult` exchanges
  `fox_code`, signs in with `fox_magic` and throws for `fox_error` ("The sign-in did not finish
  (…).", not retryable for `access_denied` and `email_not_verified`).
- Sign-in links: `sendMagicLink(email:redirectURI:)` and `signInWithMagicLink(token:region:)`.
- SMS two-factor: `setupSmsMfa(phone:mfaToken:)`, `enableSmsMfa(code:mfaToken:)` →
  `SmsMfaEnabled`, `sendSmsMfaCode()`, `removeSmsMfa(code:)`, and during sign-in
  `sendMfaSmsCode(mfaToken:)` + `verifyMfa(mfaToken:code:factor: "sms")`.
- Passkeys: `startPasskeyRegistration()`, `finishPasskeyRegistration(passkeyToken:credential:name:)`,
  `listPasskeys()`, `renamePasskey(id:name:)`, `deletePasskey(id:)`, `startPasskeySignIn()`,
  `finishPasskeySignIn(passkeyToken:credential:)`, `startPasskeyMfa(mfaToken:)` and
  `finishPasskeyMfa(mfaToken:passkeyToken:credential:)`. The passkey prompt itself stays with
  `AuthenticationServices`.
- Hosted pages: `FoxLoginClient.createPkce()` (S256), `hostedSignInURL(redirectURI:state:codeChallenge:page:locale:)`,
  `exchangeHostedCode(code:codeVerifier:redirectURI:region:)` (`POST /v1/client/hosted/token` at
  `fox_region`), `handleHostedRedirect(_:state:codeVerifier:redirectURI:)` (constant-time state
  check) and `hostedSignOutURL(redirectURI:state:locale:)`. The stored session now keeps its
  session id (sessions stored by older versions have none until the next sign-in).
- `AppConfig`: `signIn.magicLink`, providers `microsoft`/`github`/`apple`, `signUp`,
  `passwordReset`, `passkeys` (`enabled`, `rpId`) and the computed `signUpMode`,
  `passwordResetMethod` and `enabledProviders`.
- **Breaking:** `SignInResult.mfaRequired` and `.mfaSetupRequired` carry the factors the user
  can use: `.mfaRequired(mfaToken:factors:)` (`totp`, `sms`, `passkey`). Patterns like
  `case .mfaRequired(let token)` become `case .mfaRequired(let token, _)`.
- **Breaking:** `GoogleRedirect` gains `.magicLink(token:region:)`; `parseGoogleRedirect` reads
  `fox_magic` before checking the state.
- New dependency: [swift-crypto](https://github.com/apple/swift-crypto) (SHA-256 for PKCE).
- **Breaking: labels are a string or a list of strings.** `FoxUser.labels` was
  `[String: String]` and is now `[String: JSONValue]`, like `InvitationInfo.labels`: each value
  is `.string` or an `.array` of `.string` (a label group with `selection: multiple` holds a
  list). Before, a sign-in or a stored session whose user had a list-valued label failed to
  decode. New typed reads: `user.label(_:)` and `user.labelValues(_:)`. Dictionary literals
  (`labels: ["store": "kadikoy"]`, `[:]`) still compile; a `[String: String]` variable must be
  converted (`labels.mapValues { .string($0) }`), and `user.labels["store"]` is now a
  `JSONValue?`: use `user.label("store")`.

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

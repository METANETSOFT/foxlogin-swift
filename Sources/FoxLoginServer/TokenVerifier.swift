import CFoxMLDSA
import Crypto
import Foundation
import FoxLoginFrontend
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The issuer of Fox Login session tokens.
public let foxLoginIssuer = "https://api.foxlogin.app"

/// The built-in JSON Web Key Set of the Management API.
public let foxLoginJWKSURL = "https://api.foxlogin.app/.well-known/jwks.json"

/// A public key that verifies Fox Login session tokens, with the algorithm it was published
/// for: ``eddsa`` (Ed25519, 32 bytes, JWK `OKP`/`Ed25519`/`x`) or ``mlDsa44`` (FIPS 204,
/// 1312 bytes, JWK `AKP`/`ML-DSA-44`/`pub`). A token is only checked with a key of its own `alg`.
public struct FoxVerificationKey: Sendable, Equatable {
    /// The `alg` of Ed25519 tokens.
    public static let eddsa = "EdDSA"
    /// The `alg` of ML-DSA-44 tokens (RFC 9964).
    public static let mlDsa44 = "ML-DSA-44"

    /// ``eddsa`` or ``mlDsa44``.
    public let algorithm: String
    /// The raw public key bytes.
    public let publicKey: Data

    /// An Ed25519 key from its 32 raw bytes (the JWK `x`).
    public static func ed25519(_ raw: Data) throws -> FoxVerificationKey {
        guard raw.count == 32 else { throw FoxTokenVerifier.invalidKey("An Ed25519 public key has 32 bytes.") }
        return FoxVerificationKey(algorithm: eddsa, publicKey: raw)
    }

    /// An ML-DSA-44 key from its 1312-byte encoding (the JWK `pub`).
    public static func mlDsa44(_ encoded: Data) throws -> FoxVerificationKey {
        guard encoded.count == Int(FOXLOGIN_MLDSA44_PUBLICKEYBYTES) else {
            throw FoxTokenVerifier.invalidKey("An ML-DSA-44 public key has 1312 bytes.")
        }
        return FoxVerificationKey(algorithm: mlDsa44, publicKey: encoded)
    }
}

/// The claims of a verified Fox Login session token.
public struct FoxSessionClaims: Sendable, Equatable {
    public let iss: String
    /// The user id.
    public let sub: String
    /// The user's region (`EU`, `TR`, ...).
    public let rgn: String?
    /// The application id.
    public let app: String?
    /// The intended audience (the application id), present on tokens issued after
    /// fox-operations#3960. Falls back to `app` for tokens issued before `aud` existed.
    public let aud: String?
    /// The session id.
    public let sid: String?
    /// Each value is `.string` or an `.array` of `.string`.
    public let labels: [String: JSONValue]
    public let iat: Int?
    public let exp: Int
    /// How the user signed in (`pwd`, `otp`, `totp`, `passkey`, ...).
    public let amr: [String]
    /// When the user last signed in or stepped up (Unix seconds).
    public let authTime: Int?
    /// Whether a second factor was used.
    public let mfa: Bool
    public let mfaTime: Int?
    /// Absent when the user has no email.
    public let email: String?
    public let emailVerified: Bool?
    /// The primary phone number (E.164), when the application puts
    /// identifier claims in tokens.
    public let phoneNumber: String?
    public let phoneNumberVerified: Bool?
    /// The primary username, when the application puts identifier claims
    /// in tokens.
    public let preferredUsername: String?
    /// The open requirements of a restricted sign-in (`req`). `verify`
    /// never returns claims with a non-empty list: it throws
    /// `requirements_pending` (403).
    public let requirements: [String]
    /// Every claim as sent.
    public let raw: [String: JSONValue]
}

/// Verifies Fox Login session tokens on a Swift server (Vapor, Hummingbird, ...): `verifyToken`
/// of SDK contract 0.10, section 2. Lives in the separate `FoxLoginServer` product, so apps that
/// import only `FoxLogin` do not ship it.
///
/// The key is picked by the token's `kid` from the key sets (each cached for an hour; an unknown
/// `kid` fetches them again, at most every 30 seconds), and the token is refused unless its
/// `alg` is the algorithm that key was published with: EdDSA (Ed25519, checked with
/// CryptoKit / swift-crypto) or ML-DSA-44 (FIPS 204, RFC 9964: pure ML-DSA with an empty context
/// over `base64url(header).base64url(payload)`, checked with the vendored mldsa-native C library
/// in `Sources/CFoxMLDSA`; CryptoKit offers only ML-DSA-65 and ML-DSA-87). A token never chooses
/// its algorithm: `none`, `HS256`, `RS256` and anything else is refused before a signature is
/// examined. Then issuer, expiry and not-before (60 s leeway), subject and optionally the
/// application are checked. Failures throw ``FoxLoginError`` with status 401 and code
/// `invalid_token` (or `wrong_application`), or `jwks_fetch_failed`.
///
/// Only public keys are used: no secret key is needed or accepted.
public actor FoxTokenVerifier {
    private struct Cached {
        let keys: [String: FoxVerificationKey]
        let fetchedAt: Date
    }

    /// The issuer and key sets read from a discovery document.
    private struct Discovered {
        let issuer: String
        let jwksURLs: [String]
        let fetchedAt: Date
    }

    private static let cacheTTL: TimeInterval = 3600
    private static let unknownKidCooldown: TimeInterval = 30
    private static let leeway = 60
    private static let mlDsa44SignatureBytes = Int(FOXLOGIN_MLDSA44_BYTES)

    private let transport: FoxLoginTransport
    private let clock: @Sendable () -> Date
    private var cache: [String: Cached] = [:]
    /// Where the discovery document is read for the default issuer and key sets: the
    /// `discoveryURL` option, else `FOXLOGIN_BASE_URL`; `nil` means the built-in values.
    private let discoveryURL: URL?
    private var discovered: Discovered?
    private var discoveryFailedAt: Date?

    /// - Parameters:
    ///   - transport: fetches the key sets.
    ///   - clock: the current time (tests).
    ///   - discoveryURL: where to read the discovery document (a deployment root or the document's
    ///     URL) for the issuer and key sets when `verify` is not given them. Default: the
    ///     `FOXLOGIN_BASE_URL` environment variable (e.g. `https://api-staging.foxlogin.app`),
    ///     else the built-in ``foxLoginIssuer`` and ``foxLoginJWKSURL`` without reading a document.
    ///     The document's hosts must be `https` under `foxlogin.app` or this URL's host.
    public init(
        transport: FoxLoginTransport = URLSessionTransport(),
        clock: @escaping @Sendable () -> Date = { Date() },
        discoveryURL: URL? = nil
    ) {
        self.transport = transport
        self.clock = clock
        self.discoveryURL = discoveryURL ?? foxLoginBaseURLFromEnvironment()
    }

    /// Verifies `token` and returns its claims, or throws ``FoxLoginError``.
    ///
    /// - Parameters:
    ///   - applicationId: the token's audience (`aud`, or `app` on a token issued before `aud`
    ///     existed) must equal it; otherwise refused with `wrong_application` (401). Every
    ///     application in a region signs with the same region key, so without this check a
    ///     valid signature alone never says which application issued the token
    ///     (fox-operations#3960): a free account in a different application could otherwise
    ///     produce a token your backend would accept as one of your own users.
    ///   - multiApp: set `true` instead of `applicationId` only when this backend deliberately
    ///     serves more than one Fox Login application and checks `claims.aud` itself afterward.
    ///     Neither `applicationId` nor `multiApp` throws `missingApplicationId` (401): a backend
    ///     must say explicitly which application(s) it trusts.
    ///   - jwksURLs: the key sets to read keys from. Default: the discovery document's
    ///     (see `discoveryURL` / `FOXLOGIN_BASE_URL`), else ``foxLoginJWKSURL``.
    ///   - keys: keys by `kid` instead of fetching a key set (tests, pinned keys).
    ///   - issuer: the expected `iss`. Default: the discovery document's, else ``foxLoginIssuer``.
    ///   - algorithm: `EdDSA` or `ML-DSA-44`; tokens of the other one are refused.
    public func verify(
        _ token: String,
        applicationId: String? = nil,
        multiApp: Bool = false,
        jwksURLs: [String]? = nil,
        keys: [String: FoxVerificationKey]? = nil,
        issuer: String? = nil,
        algorithm: String? = nil
    ) async throws -> FoxSessionClaims {
        if let algorithm, algorithm != FoxVerificationKey.eddsa, algorithm != FoxVerificationKey.mlDsa44 {
            throw FoxLoginError(status: 0, code: "invalid_option", message: "algorithm must be EdDSA or ML-DSA-44.",
                                details: ["field": .string("algorithm")])
        }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 else { throw Self.invalid("Malformed token.") }

        let header = try Self.parseObject(parts[0], "header")
        guard case .string(let alg)? = header["alg"],
              alg == FoxVerificationKey.eddsa || alg == FoxVerificationKey.mlDsa44 else {
            // Refused before any signature is examined, including alg: none.
            throw Self.invalid("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).")
        }
        if header["crit"] != nil || header["b64"] != nil {
            throw Self.invalid("The token uses an extension that is not supported.")
        }
        guard case .string(let kid)? = header["kid"], !kid.isEmpty else {
            throw Self.invalid("The token has no key id.")
        }
        if let algorithm, algorithm != alg {
            throw Self.invalid("The application's tokens are signed with \(algorithm); this token uses \(alg).")
        }

        // Explicit values win; then the discovery document (discoveryURL / FOXLOGIN_BASE_URL);
        // then the built-in issuer and key set. Pinned `keys` read no document.
        var resolvedIssuer = issuer ?? foxLoginIssuer
        var resolvedJWKS = jwksURLs ?? [foxLoginJWKSURL]
        if keys == nil, issuer == nil || jwksURLs == nil, let found = await discoveredDefaults() {
            if issuer == nil { resolvedIssuer = found.issuer }
            if jwksURLs == nil { resolvedJWKS = found.jwksURLs }
        }

        let key = try await findKey(kid, keys: keys, urls: resolvedJWKS)
        guard key.algorithm == alg else { throw Self.invalid("The token's algorithm is not the algorithm of its key.") }

        let signature = try Self.decodePart(parts[2], "signature")
        let input = Data("\(parts[0]).\(parts[1])".utf8)
        let ok = key.algorithm == FoxVerificationKey.eddsa
            ? Self.verifyEd25519(key: key.publicKey, input: input, signature: signature)
            : try Self.verifyMlDsa44(key: key.publicKey, input: input, signature: signature)
        guard ok else { throw Self.invalid("Signature verification failed.") }

        let claims = try checkClaims(try Self.parseObject(parts[1], "payload"), issuer: resolvedIssuer)
        if let applicationId {
            if applicationId != (claims.aud ?? claims.app) {
                throw FoxLoginError(status: 401, code: "wrong_application", message: "The token belongs to another application.")
            }
        } else if !multiApp {
            // Every application in a region signs with the same region key: without an
            // applicationId (or an explicit multiApp opt-in) a valid signature alone never
            // says which application issued the token (fox-operations#3960).
            throw FoxLoginError(
                status: 401, code: FoxLoginErrorCode.missingApplicationId,
                message: "verify() needs applicationId (or multiApp: true) to know which application's tokens to accept."
            )
        }
        if !claims.requirements.isEmpty {
            // A restricted token of a sign-in that still owes something is never a signed-in user.
            throw FoxLoginError(
                status: 403,
                code: FoxLoginErrorCode.requirementsPending,
                message: "This sign-in still has requirements to meet; the token only works for meeting them.",
                details: ["requirements": .array(claims.requirements.map { JSONValue.string($0) })]
            )
        }
        return claims
    }

    /// Forgets the cached key sets (and the discovery document's issuer and key sets).
    public func clearCache() {
        cache.removeAll()
        discovered = nil
        discoveryFailedAt = nil
    }

    /// The issuer and key sets of the discovery document at `discoveryURL`, cached for an hour;
    /// `nil` without a `discoveryURL`, or when the document cannot be read or names a host that
    /// is not trusted (then the built-in values are used; a failure is retried after 30 s).
    private func discoveredDefaults() async -> Discovered? {
        guard let base = discoveryURL else { return nil }
        let now = clock()
        if let discovered, now.timeIntervalSince(discovered.fetchedAt) < Self.cacheTTL {
            return discovered
        }
        if let failed = discoveryFailedAt, now.timeIntervalSince(failed) < Self.unknownKidCooldown {
            return discovered
        }
        var string = base.absoluteString
        if !string.contains("/.well-known/") {
            while string.hasSuffix("/") { string.removeLast() }
            string += "/.well-known/foxlogin-configuration"
        }
        guard let url = URL(string: string) else { return nil }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if case let (data, response)? = try? await transport.send(request), response.statusCode == 200,
           let document = DiscoveryDocument.parse(data),
           document.namesOnlyTrustedHosts(trusting: [base.absoluteString]),
           !document.jwksURIs.isEmpty {
            let found = Discovered(issuer: document.issuer, jwksURLs: document.jwksURIs, fetchedAt: now)
            discovered = found
            discoveryFailedAt = nil
            return found
        }
        discoveryFailedAt = now
        return discovered
    }

    private func findKey(_ kid: String, keys: [String: FoxVerificationKey]?, urls: [String]) async throws -> FoxVerificationKey {
        if let keys {
            guard let key = keys[kid] else { throw Self.invalid("Unknown key id.") }
            return key
        }
        let now = clock()
        var fetchable = false
        for url in urls {
            let cached = cache[url]
            if let cached, now.timeIntervalSince(cached.fetchedAt) < Self.cacheTTL, let known = cached.keys[kid] {
                return known
            }
            // An unknown kid fetches the set again, but not more often than every 30 seconds:
            // made-up key ids must not make us hammer the JWKS endpoint.
            if cached == nil || now.timeIntervalSince(cached!.fetchedAt) >= Self.unknownKidCooldown {
                fetchable = true
            }
        }
        guard fetchable else { throw Self.invalid("Unknown key id.") }
        var failure: FoxLoginError?
        var answered = false
        var found: FoxVerificationKey?
        for url in urls {
            let set: [String: FoxVerificationKey]
            if let cached = cache[url], clock().timeIntervalSince(cached.fetchedAt) < Self.unknownKidCooldown {
                set = cached.keys
            } else {
                do {
                    set = try await fetchJWKS(url)
                } catch let error as FoxLoginError {
                    failure = error
                    continue
                }
                cache[url] = Cached(keys: set, fetchedAt: clock())
            }
            answered = true
            if found == nil { found = set[kid] }
        }
        if let found { return found }
        if !answered, let failure { throw failure }
        throw Self.invalid("Unknown key id.")
    }

    private func fetchJWKS(_ url: String) async throws -> [String: FoxVerificationKey] {
        guard let target = URL(string: url) else {
            throw FoxLoginError(status: 0, code: "jwks_fetch_failed", message: "The JWKS URL is not valid.")
        }
        var request = URLRequest(url: target)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await transport.send(request)
        } catch {
            throw FoxLoginError(status: 0, code: "jwks_fetch_failed",
                                message: "Could not fetch the JSON Web Key Set: \(error)", retryable: true)
        }
        guard response.statusCode == 200 else {
            throw FoxLoginError(status: response.statusCode, code: "jwks_fetch_failed",
                                message: "The JWKS endpoint returned HTTP \(response.statusCode).",
                                retryable: response.statusCode >= 500)
        }
        return try Self.parseJWKSKeys(data)
    }

    /// Parses a JSON Web Key Set into verification keys by `kid`: Ed25519 (`kty` `OKP`, `crv`
    /// `Ed25519`, `x`) and ML-DSA-44 (`kty` `AKP`, `alg` `ML-DSA-44`, `pub`). Other, non-signing
    /// and malformed keys are left out.
    public static func parseJWKSKeys(_ data: Data) throws -> [String: FoxVerificationKey] {
        guard let root = try? JSONDecoder().decode([String: JSONValue].self, from: data) else {
            throw FoxLoginError(status: 0, code: "jwks_fetch_failed", message: "The JSON Web Key Set is not valid JSON.")
        }
        var result: [String: FoxVerificationKey] = [:]
        guard case .array(let keys)? = root["keys"] else { return result }
        for case .object(let jwk) in keys {
            guard case .string(let kid)? = jwk["kid"], !kid.isEmpty else { continue }
            if let use = jwk["use"], use != .string("sig") { continue }
            let alg = jwk["alg"]
            if jwk["kty"] == .string("OKP"), jwk["crv"] == .string("Ed25519"),
               alg == nil || alg == .string(FoxVerificationKey.eddsa) || alg == .string("Ed25519") {
                if case .string(let x)? = jwk["x"], let raw = base64URL(x), let key = try? FoxVerificationKey.ed25519(raw) {
                    result[kid] = key
                }
            } else if jwk["kty"] == .string("AKP"), alg == .string(FoxVerificationKey.mlDsa44) {
                if case .string(let pub)? = jwk["pub"], let raw = base64URL(pub), let key = try? FoxVerificationKey.mlDsa44(raw) {
                    result[kid] = key
                }
            }
        }
        return result
    }

    /// Ed25519 (RFC 8032) over `input`.
    public static func verifyEd25519(key: Data, input: Data, signature: Data) -> Bool {
        guard key.count == 32, signature.count == 64,
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: key) else { return false }
        return publicKey.isValidSignature(signature, for: input)
    }

    /// RFC 9964: pure ML-DSA-44 with an empty context over `base64url(header).base64url(payload)`.
    public static func verifyMlDsa44(key: Data, input: Data, signature: Data) throws -> Bool {
        guard key.count == Int(FOXLOGIN_MLDSA44_PUBLICKEYBYTES) else {
            throw invalid("The ML-DSA-44 key has the wrong length.")
        }
        guard signature.count == mlDsa44SignatureBytes else { throw invalid("The signature has the wrong length.") }
        let k = [UInt8](key), m = [UInt8](input), s = [UInt8](signature)
        return foxlogin_mldsa44_verify(s, s.count, m, m.count, k, k.count) == 1
    }

    /// Before a sensitive action: throws ``FoxLoginError`` `step_up_required` (403,
    /// `details["factor"]` `password` or `mfa`) unless `claims` show a recent and strong enough
    /// sign-in. A token without `auth_time` is not fresh.
    public static func requireFreshAuth(
        _ claims: FoxSessionClaims,
        maxAge: TimeInterval? = nil,
        mfa: Bool = false,
        mfaMaxAge: TimeInterval? = nil,
        now: Date = Date()
    ) throws {
        let t = Int(now.timeIntervalSince1970)
        func recent(_ at: Int?, _ limit: TimeInterval) -> Bool {
            guard let at, at > 0 else { return false }
            return t - at <= Int(limit)
        }
        if let maxAge, !recent(claims.authTime, maxAge) {
            throw stepUp("password", "Confirm it is you to continue.")
        }
        if mfa || mfaMaxAge != nil {
            guard claims.mfa else { throw stepUp("mfa", "This action needs two-factor authentication.") }
            if let mfaMaxAge, !recent(claims.mfaTime, mfaMaxAge) {
                throw stepUp("mfa", "Confirm your two-factor code to continue.")
            }
        }
    }

    private static func stepUp(_ factor: String, _ message: String) -> FoxLoginError {
        FoxLoginError(status: 403, code: "step_up_required", message: message, details: ["factor": .string(factor)])
    }

    private func checkClaims(_ p: [String: JSONValue], issuer: String) throws -> FoxSessionClaims {
        let now = Int(clock().timeIntervalSince1970)
        guard case .string(let iss)? = p["iss"], iss == issuer else { throw Self.invalid("Unexpected issuer.") }
        guard let exp = Self.integer(p["exp"]) else { throw Self.invalid("The token has no expiry.") }
        if now - Self.leeway >= exp { throw Self.invalid("Token has expired.") }
        if let nbfValue = p["nbf"] {
            guard let nbf = Self.integer(nbfValue), nbf - Self.leeway <= now else {
                throw Self.invalid("The token is not valid yet.")
            }
        }
        guard case .string(let sub)? = p["sub"], !sub.isEmpty else { throw Self.invalid("The token has no subject.") }
        func str(_ k: String) -> String? {
            if case .string(let v)? = p[k] { return v }
            return nil
        }
        func bool(_ k: String) -> Bool? {
            if case .bool(let v)? = p[k] { return v }
            return nil
        }
        var labels: [String: JSONValue] = [:]
        if case .object(let raw)? = p["labels"] {
            for (k, v) in raw {
                switch v {
                case .string: labels[k] = v
                case .array(let items): labels[k] = .array(items.filter { if case .string = $0 { return true }; return false })
                default: break
                }
            }
        }
        var amr: [String] = []
        if case .array(let items)? = p["amr"] {
            amr = items.compactMap { if case .string(let s) = $0 { return s }; return nil }
        }
        var req: [String] = []
        switch p["req"] {
        case .array(let items)?:
            req = items.compactMap { if case .string(let s) = $0 { return s }; return nil }
            // Something unreadable in the list still restricts the token.
            if req.isEmpty && !items.isEmpty { req = ["unknown"] }
        case .string(let one)? where !one.isEmpty:
            req = [one]
        default:
            break
        }
        return FoxSessionClaims(
            iss: iss, sub: sub, rgn: str("rgn"), app: str("app"), aud: str("aud"), sid: str("sid"), labels: labels,
            iat: Self.integer(p["iat"]), exp: exp, amr: amr, authTime: Self.integer(p["auth_time"]),
            mfa: bool("mfa") ?? false, mfaTime: Self.integer(p["mfa_time"]), email: str("email"),
            emailVerified: bool("email_verified"), phoneNumber: str("phone_number"),
            phoneNumberVerified: bool("phone_number_verified"), preferredUsername: str("preferred_username"),
            requirements: req, raw: p
        )
    }

    private static func integer(_ value: JSONValue?) -> Int? {
        guard case .number(let n)? = value, n.rounded() == n, abs(n) < 1e15 else { return nil }
        return Int(n)
    }

    private static func parseObject(_ part: String, _ what: String) throws -> [String: JSONValue] {
        let bytes = try decodePart(part, what)
        guard let object = try? JSONDecoder().decode([String: JSONValue].self, from: bytes) else {
            throw invalid("Malformed token \(what).")
        }
        return object
    }

    private static func decodePart(_ part: String, _ what: String) throws -> Data {
        guard let data = base64URL(part) else { throw invalid("Malformed token \(what).") }
        return data
    }

    static func base64URL(_ s: String) -> Data? {
        guard !s.isEmpty, s.utf8.allSatisfy({ c in
            (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 95
        }) else { return nil }
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if b.count % 4 == 1 { return nil }
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }

    static func invalid(_ message: String) -> FoxLoginError {
        FoxLoginError(status: 401, code: "invalid_token", message: message)
    }

    static func invalidKey(_ message: String) -> FoxLoginError {
        FoxLoginError(status: 0, code: "invalid_key", message: message)
    }
}

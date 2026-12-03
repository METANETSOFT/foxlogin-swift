import Foundation

// Format checks that run in the app before anything is sent. The API applies the same rules
// (and decides), so these only give users a faster, clearer error.

/// Checks that `email` looks like an email address.
///
/// The rule, after trimming surrounding whitespace:
/// - at most 254 characters, and 1 to 64 characters before the last `@`;
/// - something before the `@`, a domain with a dot after it, no spaces and
///   no second `@`;
/// - no `..` in the domain.
///
/// It does not prove the address exists: Fox Login sends a 6-digit code
/// for that.
///
/// ```swift
/// isValidEmail("ayse@anka.com.tr") // true
/// isValidEmail("ayse@anka")        // false: no dot in the domain
/// isValidEmail("a@b..co")          // false: ".." in the domain
/// ```
public func isValidEmail(_ email: String) -> Bool {
    let e = email.trimmingCharacters(in: .whitespacesAndNewlines)
    let units = Array(e.utf16)
    if units.count > 254 { return false }
    guard let at = units.lastIndex(of: 0x40), at >= 1, at <= 64 else { return false }
    guard fullMatch(#"^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+\z"#, e) else { return false }
    let domain = String(decoding: units[at...], as: UTF16.self)
    return domain.range(of: "..") == nil
}

/// Normalises a phone number to the international (E.164) form Fox Login
/// stores, or returns `nil` when it can't be one.
///
/// The rule: surrounding whitespace, spaces, dashes and brackets are
/// removed; what is left must be `+`, the country code (`+90` Türkiye,
/// `+49` Germany, `+1` USA…) and 7 to 15 digits in all, not starting
/// with `0`.
///
/// ```swift
/// normalizePhone("+90 (532) 123-45-67") // "+905321234567"
/// normalizePhone("0532 123 45 67")      // nil: the country code is missing
/// ```
public func normalizePhone(_ phone: String) -> String? {
    let p = String(
        phone.trimmingCharacters(in: .whitespacesAndNewlines)
            .filter { !($0.isWhitespace || $0 == "-" || $0 == "(" || $0 == ")") }
    )
    return fullMatch(#"^\+[1-9][0-9]{6,14}\z"#, p) ? p : nil
}

/// True when `phone` has a `+`, a country code and 7 to 15 digits, that is
/// when `normalizePhone(_:)` returns a value.
///
/// ```swift
/// isValidPhone("+1 415 555 2671") // true
/// isValidPhone("05321234567")     // false: needs + and the country code
/// ```
public func isValidPhone(_ phone: String) -> Bool {
    normalizePhone(phone) != nil
}

/// Checks a username: after trimming, 3 to 32 characters, only letters
/// (`A`–`Z`, `a`–`z`), digits, `_`, `.` and `-` — no `@`, so a username never
/// looks like an email. Usernames are unique in the application, ignoring
/// case: check with `FoxLoginClient.checkAvailability(field:value:)`.
///
/// ```swift
/// isValidUsername("ece_k") // true
/// isValidUsername("ec")    // false: too short
/// isValidUsername("a@b")   // false: "@" is not allowed
/// ```
public func isValidUsername(_ username: String) -> Bool {
    fullMatch(#"^[A-Za-z0-9_.-]{3,32}\z"#, username.trimmingCharacters(in: .whitespacesAndNewlines))
}

/// Whether `pattern` (anchored with `^` and `\z`) matches `value`.
private func fullMatch(_ pattern: String, _ value: String) -> Bool {
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return regex.firstMatch(in: value, options: [], range: range) != nil
}

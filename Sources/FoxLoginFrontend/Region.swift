import Foundation

/// The region right after `prefix` in `value`: 2 to 8 lowercase ASCII letters, then any
/// digits (the server number, ignored: `usr_eu1_…` after `usr_` → `eu`, as `usr_eu_…`), then
/// `_` and at least one more character. `nil` when `value` has no such part.
func regionCode(after prefix: String, in value: String) -> String? {
    guard value.hasPrefix(prefix) else { return nil }
    let rest = value.dropFirst(prefix.count)
    guard let separator = rest.firstIndex(of: "_"),
          rest.index(after: separator) < rest.endIndex else { return nil }
    let code = rest[rest.startIndex..<separator]
    let letters = code.prefix(while: { $0.isASCII && $0.isLowercase && $0.isLetter })
    let digits = code.dropFirst(letters.count)
    guard (2...8).contains(letters.count),
          digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
    return String(letters)
}

/// Reads the region out of a publishable key, e.g. `pk_live_eu_…` → `eu` (also `pk_live_eu1_…`).
///
/// Throws `FoxLoginError` (`invalid_publishable_key`) when `key` does not
/// match the `pk_<live|test>_<region>_…` shape.
public func regionFromPublishableKey(_ key: String) throws -> String {
    if let region = regionCode(after: "pk_live_", in: key) ?? regionCode(after: "pk_test_", in: key) {
        return region
    }
    throw FoxLoginError(
        status: 0,
        code: "invalid_publishable_key",
        message: "The publishable key must look like pk_live_<region>_…"
    )
}

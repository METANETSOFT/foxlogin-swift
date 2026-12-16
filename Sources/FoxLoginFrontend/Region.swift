import Foundation

/// The region code right after `prefix` in `value` (`usr_eu1_…` after `usr_` → `eu1`): 2 to 8
/// lowercase ASCII letters or digits, starting with a letter (the server's rule for region
/// codes), then `_` and at least one more character. `nil` when `value` has no such part.
func regionCode(after prefix: String, in value: String) -> String? {
    guard value.hasPrefix(prefix) else { return nil }
    let rest = value.dropFirst(prefix.count)
    guard let separator = rest.firstIndex(of: "_") else { return nil }
    let region = rest[rest.startIndex..<separator]
    guard (2...8).contains(region.count),
          let first = region.first, first.isASCII, first.isLowercase, first.isLetter,
          region.allSatisfy({ $0.isASCII && ($0.isNumber || ($0.isLowercase && $0.isLetter)) }),
          rest.index(after: separator) < rest.endIndex
    else { return nil }
    return String(region)
}

/// Reads the region out of a publishable key, e.g. `pk_live_eu_…` → `eu`, `pk_live_eu1_…` → `eu1`.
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

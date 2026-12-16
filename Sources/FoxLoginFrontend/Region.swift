import Foundation

/// Reads the region out of a publishable key, e.g. `pk_live_eu_…` → `eu`.
///
/// Throws `FoxLoginError` (`invalid_publishable_key`) when `key` does not
/// match the `pk_<live|test>_<region>_…` shape.
public func regionFromPublishableKey(_ key: String) throws -> String {
    for prefix in ["pk_live_", "pk_test_"] {
        guard key.hasPrefix(prefix) else { continue }
        let rest = key.dropFirst(prefix.count)
        guard rest.count > 3 else { continue }
        let region = rest.prefix(2)
        let separatorIndex = rest.index(rest.startIndex, offsetBy: 2)
        guard rest[separatorIndex] == "_" else { continue }
        guard region.count == 2, region.allSatisfy({ $0.isASCII && $0.isLowercase && $0.isLetter }) else { continue }
        return String(region)
    }
    throw FoxLoginError(
        status: 0,
        code: "invalid_publishable_key",
        message: "The publishable key must look like pk_live_<region>_…"
    )
}

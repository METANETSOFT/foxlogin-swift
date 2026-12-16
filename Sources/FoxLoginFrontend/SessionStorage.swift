import Foundation

/// Where `FoxLoginClient` keeps the session (refresh token, access token and
/// user) between app launches.
public protocol SessionStorage: Sendable {
    func get(_ key: String) async throws -> String?
    func set(_ key: String, value: String) async throws
    func remove(_ key: String) async throws
}

/// Keeps the session in memory only: gone when the process exits. The safe
/// default.
public actor MemorySessionStorage: SessionStorage {
    private var values: [String: String] = [:]

    public init() {}

    public func get(_ key: String) async throws -> String? {
        values[key]
    }

    public func set(_ key: String, value: String) async throws {
        values[key] = value
    }

    public func remove(_ key: String) async throws {
        values.removeValue(forKey: key)
    }
}

#if canImport(Security)
import Security

/// Persists the session in the Keychain. Available on Apple platforms only.
public actor KeychainSessionStorage: SessionStorage {
    private let service: String
    private let accessGroup: String?

    public init(service: String = "app.foxlogin.sdk", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func baseQuery(for key: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    public func get(_ key: String) async throws -> String? {
        var query = baseQuery(for: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw FoxLoginError(status: 0, code: "keychain_error", message: "SecItemCopyMatching failed with status \(status)")
        }
        return String(data: data, encoding: .utf8)
    }

    public func set(_ key: String, value: String) async throws {
        let data = Data(value.utf8)
        let query = baseQuery(for: key)
        let updateStatus = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw FoxLoginError(status: 0, code: "keychain_error", message: "SecItemAdd failed with status \(addStatus)")
            }
        } else if updateStatus != errSecSuccess {
            throw FoxLoginError(status: 0, code: "keychain_error", message: "SecItemUpdate failed with status \(updateStatus)")
        }
    }

    public func remove(_ key: String) async throws {
        let status = SecItemDelete(baseQuery(for: key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw FoxLoginError(status: 0, code: "keychain_error", message: "SecItemDelete failed with status \(status)")
        }
    }
}
#endif

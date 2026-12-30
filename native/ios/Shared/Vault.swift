import Foundation
import Security

// Both targets have the same single keychain access group. No secrets in VPN preferences.
enum Vault {
    private static var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "dev.harborwing.tunnel",
            kSecAttrAccount as String: "active-profile",
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func read() throws -> Catalog? {
        var q = query
        q[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw ProfileError.keychain }
        return try Catalog.decode(data)
    }

    static func save(_ profile: Catalog) throws {
        if profile.selected != nil { _ = try profile.configuration() }
        let values: [String: Any] = [
            kSecValueData as String: try JSONEncoder().encode(profile),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(query as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(values) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw ProfileError.keychain }
    }
}

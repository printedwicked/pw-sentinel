import Foundation
import Security

/// Secrets in the Keychain (dashboard key, device key); everything else in UserDefaults.
enum Keys {
    private static let service = "com.example.pwsentinel"

    static var dashKey: String {
        get { read("dash_key") ?? "" }
        set { write("dash_key", newValue) }
    }
    static var deviceKey: String {
        get { read("device_key") ?? "" }
        set { write("device_key", newValue) }
    }
    static var isConfigured: Bool { !dashKey.isEmpty }

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }
    private static func read(_ account: String) -> String? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
    private static func write(_ account: String, _ value: String) {
        SecItemDelete(query(account) as CFDictionary)
        guard !value.isEmpty else { return }
        var q = query(account)
        q[kSecValueData as String] = value.data(using: .utf8)!
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
}

/// Non-secret settings and reporting state.
enum Settings {
    static let defaultBase = "https://sentinel.example.com"
    private static let d = UserDefaults.standard

    static var baseURL: String {
        get { normalise(d.string(forKey: "base_url") ?? defaultBase) }
        set { d.set(normalise(newValue), forKey: "base_url") }
    }
    static var deviceId: Int { get { d.integer(forKey: "device_id") } set { d.set(newValue, forKey: "device_id") } }
    static var deviceName: String {
        get { d.string(forKey: "device_name") ?? "" }
        set { d.set(newValue, forKey: "device_name") }
    }
    static var shareLocation: Bool { get { d.bool(forKey: "share_loc") } set { d.set(newValue, forKey: "share_loc") } }
    static var lastReportAt: TimeInterval { get { d.double(forKey: "rep_at") } set { d.set(newValue, forKey: "rep_at") } }
    static var lastReportNote: String { get { d.string(forKey: "rep_note") ?? "" } set { d.set(newValue, forKey: "rep_note") } }

    static func normalise(_ raw: String) -> String {
        var b = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while b.hasSuffix("/") { b.removeLast() }
        if b.isEmpty { return defaultBase }
        if !b.hasPrefix("http://") && !b.hasPrefix("https://") { b = "https://" + b }
        return b
    }

    static var dashRoot: String { baseURL + "/admin/security/" }

    /// Dashboard page URL carrying the key.
    static func pageURL(_ page: String) -> URL {
        var c = URLComponents(string: dashRoot + page)!
        c.queryItems = [URLQueryItem(name: "key", value: Keys.dashKey)]
        return c.url!
    }
}

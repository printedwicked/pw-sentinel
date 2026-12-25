import Foundation
import UIKit
import LocalAuthentication
import Network
import CoreTelephony
import CoreLocation

/// What this phone can say about itself without entitlements: posture,
/// battery, network, and (opt-in) the last location fix.
enum DeviceFacts {
    static func posture() -> [String: Any] {
        let ctx = LAContext()
        var err: NSError?
        let lock = ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err)
        let bio = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return [
            "lock": lock,
            "biometrics": bio,
            "root": looksJailbroken(),
            "dev_opts": false,                 // no equivalent on iOS
            "adb": false,
            "unknown_sources": false,
            "os": UIDevice.current.systemVersion,
            "vpn": vpnActive() ? "other" : "none",
            "guard": false,                    // the DNS tunnel needs the paid team's Network Extension entitlement
        ]
    }

    static func looksJailbroken() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        let paths = ["/Applications/Cydia.app", "/Applications/Sileo.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
                     "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/private/var/lib/apt/", "/usr/bin/ssh", "/var/jb"]
        for p in paths where FileManager.default.fileExists(atPath: p) { return true }
        let probe = "/private/pw-sentinel-\(UUID().uuidString)"
        if (try? "x".write(toFile: probe, atomically: true, encoding: .utf8)) != nil {
            try? FileManager.default.removeItem(atPath: probe); return true
        }
        return false
        #endif
    }

    static func vpnActive() -> Bool {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
              let scoped = settings["__SCOPED__"] as? [String: Any] else { return false }
        return scoped.keys.contains { $0.hasPrefix("tun") || $0.hasPrefix("tap") || $0.hasPrefix("ppp") || $0.hasPrefix("ipsec") || $0.hasPrefix("utun") }
    }

    static func battery() -> (Int, Bool) {
        UIDevice.current.isBatteryMonitoringEnabled = true
        let pct = Int(max(0, UIDevice.current.batteryLevel) * 100)
        let st = UIDevice.current.batteryState
        return (pct, st == .charging || st == .full)
    }

    static func network() -> [String: Any] {
        var j: [String: Any] = [:]
        let m = NWPathMonitor()
        let sem = DispatchSemaphore(value: 0)
        var path: NWPath?
        m.pathUpdateHandler = { p in path = p; sem.signal() }
        m.start(queue: DispatchQueue(label: "pw.path"))
        _ = sem.wait(timeout: .now() + 1.5)
        m.cancel()
        if let p = path {
            j["type"] = p.usesInterfaceType(.wifi) ? "wifi" : p.usesInterfaceType(.cellular) ? "cell" : p.usesInterfaceType(.wiredEthernet) ? "ethernet" : (p.status == .satisfied ? "other" : "none")
            j["metered"] = p.isExpensive ? 1 : 0
        }
        j["vpn"] = vpnActive() ? "other" : "none"
        let tel = CTTelephonyNetworkInfo()
        if let carrier = tel.serviceSubscriberCellularProviders?.values.first?.carrierName, !carrier.isEmpty, carrier != "--" { j["carrier"] = carrier }
        if let ip = localIPv4() { j["ip"] = ip }
        return j
    }

    private static func localIPv4() -> String? {
        var addr: String?
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = p.pointee
            guard ifa.ifa_addr.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: ifa.ifa_name)
            guard name == "en0" || name == "pdp_ip0" else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(ifa.ifa_addr, socklen_t(ifa.ifa_addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                addr = String(cString: host)
                if name == "en0" { break }
            }
        }
        return addr
    }

    static func model() -> String {
        var s = utsname(); uname(&s)
        let id = withUnsafePointer(to: &s.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
        return "Apple \(id)"
    }
}

/// Last known location, only when the person switched sharing on and allowed it.
final class LocationGrabber: NSObject, CLLocationManagerDelegate {
    static let shared = LocationGrabber()
    private let lm = CLLocationManager()
    private(set) var last: CLLocation?
    override init() { super.init(); lm.delegate = self; lm.desiredAccuracy = kCLLocationAccuracyHundredMeters }

    var authorised: Bool { lm.authorizationStatus == .authorizedWhenInUse || lm.authorizationStatus == .authorizedAlways }
    func request() { lm.requestWhenInUseAuthorization() }
    func refresh() { if authorised { lm.requestLocation() } }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) { last = locations.last ?? lm.location }
    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {}
    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) { if authorised { lm.requestLocation() } }

    func json() -> [String: Any]? {
        guard Settings.shareLocation, authorised, let l = last ?? lm.location else { return nil }
        return ["lat": l.coordinate.latitude, "lon": l.coordinate.longitude, "acc": Int(l.horizontalAccuracy), "at": Int(l.timestamp.timeIntervalSince1970)]
    }
}

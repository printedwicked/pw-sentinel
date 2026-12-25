import Foundation
import UIKit
import BackgroundTasks

/// Enrols the phone with Sentinel's device endpoint and reports posture,
/// battery, network and the opt-in location fix. No DNS events on iOS until
/// the paid team's Network Extension entitlement lets the Guard tunnel exist.
/// Same wire protocol as the Android app (hub/device.php).
enum Reporter {
    static let taskId = "com.example.pwsentinel.report"
    static let interval: TimeInterval = 15 * 60

    static func registerBackgroundTask() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: taskId, using: nil) { task in
            guard let t = task as? BGAppRefreshTask else { return }
            schedule()
            let work = Task {
                let note = await report()
                await MainActor.run { Settings.lastReportNote = note }
                t.setTaskCompleted(success: true)
            }
            t.expirationHandler = { work.cancel(); t.setTaskCompleted(success: false) }
        }
    }

    static func schedule() {
        let req = BGAppRefreshTaskRequest(identifier: taskId)
        req.earliestBeginDate = Date(timeIntervalSinceNow: interval)
        try? BGTaskScheduler.shared.submit(req)
    }

    /// One full report. Returns a short note for the Guard tab.
    static func report() async -> String {
        guard Keys.isConfigured else { return "no dashboard key" }
        var key = Keys.deviceKey
        if key.isEmpty {
            guard let k = await enrol() else { return Settings.lastReportNote.isEmpty ? "enrol failed" : Settings.lastReportNote }
            key = k
        }
        await MainActor.run { LocationGrabber.shared.refresh() }
        let (bat, charging) = await MainActor.run { DeviceFacts.battery() }
        var body: [String: Any] = [
            "v": 1,
            "app_ver": appVersion,
            "platform": "ios",
            "device": ["model": DeviceFacts.model(), "android": "iOS " + UIDevice.current.systemVersion, "patch": UIDevice.current.systemVersion,
                       "battery": bat, "charging": charging ? 1 : 0],
            "net": DeviceFacts.network(),
            "posture": DeviceFacts.posture(),
            "guard": ["on": false, "feed_count": 0, "feed_at": 0, "feed_signed": 0, "uptime_s": 0, "note": "DNS guard needs the Network Extension entitlement (paid team)"],
            "rules_rev": "",
            "events": [[String: Any]](),
        ]
        if let loc = await MainActor.run(body: { LocationGrabber.shared.json() }) { body["loc"] = loc }

        let (code, resp) = await post(url: Settings.baseURL + "/admin/security/hub/device.php", body: body, deviceKey: key)
        if code == 404 { Keys.deviceKey = ""; return "Sentinel refused the device key — will re-enrol" }
        guard code == 200, let r = resp, (r["ok"] as? Int) == 1 else { return "server error \(code)" }
        Settings.lastReportAt = Date().timeIntervalSince1970
        return "reported (device #\(Settings.deviceId))"
    }

    private static func enrol() async -> String? {
        let name = Settings.deviceName.isEmpty ? UIDevice.current.name : Settings.deviceName
        let body: [String: Any] = ["name": name, "model": DeviceFacts.model(), "android": "iOS " + UIDevice.current.systemVersion,
                                   "patch": UIDevice.current.systemVersion, "app_ver": appVersion]
        var c = URLComponents(string: Settings.baseURL + "/admin/security/hub/device.php")!
        c.queryItems = [URLQueryItem(name: "fmt", value: "enrol"), URLQueryItem(name: "key", value: Keys.dashKey)]
        let (code, resp) = await post(url: c.url!.absoluteString, body: body, deviceKey: nil)
        if code == 404 { await MainActor.run { Settings.lastReportNote = "enrol refused: wrong dashboard key, or Sentinel has no Devices support yet" }; return nil }
        guard let r = resp, (r["ok"] as? Int) == 1, let key = r["key"] as? String, key.hasPrefix("pwd_") else {
            await MainActor.run { Settings.lastReportNote = "enrol failed (\(code))" }; return nil
        }
        Keys.deviceKey = key
        await MainActor.run { Settings.deviceId = r["id"] as? Int ?? 0 }
        return key
    }

    private static func post(url: String, body: [String: Any], deviceKey: String?) async -> (Int, [String: Any]?) {
        guard let u = URL(string: url), let data = try? JSONSerialization.data(withJSONObject: body) else { return (0, nil) }
        var req = URLRequest(url: u)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("PWSentinelApp/iOS \(appVersion)", forHTTPHeaderField: "User-Agent")
        if let k = deviceKey { req.setValue(k, forHTTPHeaderField: "X-Sentinel-Device") }
        req.httpBody = data
        req.timeoutInterval = 30
        do {
            let (d, r) = try await URLSession.shared.data(for: req)
            let code = (r as? HTTPURLResponse)?.statusCode ?? 0
            let j = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
            return (code, j)
        } catch { return (0, nil) }
    }

    static var appVersion: String {
        let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
        let b = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
        return "\(v) (\(b))"
    }
}

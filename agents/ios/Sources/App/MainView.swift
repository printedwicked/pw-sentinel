import SwiftUI

/// Tabs: Node (this phone's own stats, with a switch to the whole network),
/// Live (the dashboard), Guard, Sites, Intel.
struct MainView: View {
    @EnvironmentObject var session: SessionState
    @State private var reload = 0

    private func page(_ p: String) -> URL { Settings.pageURL(p) }

    /// This phone's node page once enrolled, the fleet page otherwise.
    private var nodeURL: URL {
        let id = Settings.deviceId
        return id > 0 ? Settings.pageURL("devices.php?mine=\(id)") : Settings.pageURL("devices.php")
    }

    var body: some View {
        TabView {
            tab(nodeURL).tabItem { Label("Node", systemImage: "iphone.radiowaves.left.and.right") }
            tab(page("")).tabItem { Label("Live", systemImage: "eye") }
            GuardView().tabItem { Label("Guard", systemImage: "shield.lefthalf.filled") }
            tab(page("sites.php")).tabItem { Label("Sites", systemImage: "server.rack") }
            tab(page("intel.php")).tabItem { Label("Intel", systemImage: "antenna.radiowaves.left.and.right") }
        }
        .tint(Color.accentColor)
    }

    private func tab(_ url: URL) -> some View {
        DashboardWebView(url: url, reloadToken: $reload) {
            // Sentinel answered 404: the key was rejected.
            Keys.dashKey = ""
            session.setupNotice = "Sentinel answered 404 — the key was rejected (or the site address is wrong). Check and try again."
            session.configured = false
        }
        .ignoresSafeArea(edges: .bottom)
        .background(Color(red: 0.02, green: 0.02, blue: 0.02))
    }
}

/// Guard on iOS: reporting only until the paid team's Network Extension
/// entitlement lets the DNS tunnel exist.
struct GuardView: View {
    @State private var note = Settings.lastReportNote
    @State private var busy = false
    @State private var shareLoc = Settings.shareLocation
    @State private var posture: [String: Any] = [:]
    @State private var net: [String: Any] = [:]

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("DNS Guard").font(.headline)
                            Text("Needs Apple's Network Extension entitlement, which only a paid developer team gets. The Android build has it today; this build reports posture, battery, network and location instead.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "shield.slash").foregroundStyle(.secondary)
                    }
                }
                Section("Reporting to Sentinel") {
                    let id = Settings.deviceId
                    Text(id > 0 ? "Device #\(id) · last report \(ago(Settings.lastReportAt))" : "Not enrolled yet — the first report enrols this phone with the dashboard key.")
                        .font(.footnote).foregroundStyle(.secondary)
                    if !note.isEmpty { Text(note).font(.footnote) }
                    Toggle("Share last known location with Sentinel", isOn: $shareLoc)
                        .onChange(of: shareLoc) { on in
                            Settings.shareLocation = on
                            if on { LocationGrabber.shared.request(); LocationGrabber.shared.refresh() }
                        }
                    Button {
                        busy = true
                        Task { let n = await Reporter.report(); await MainActor.run { note = n; Settings.lastReportNote = n; busy = false } }
                    } label: { HStack { Text("Report now"); if busy { Spacer(); ProgressView() } } }
                    .disabled(busy)
                }
                Section("This phone") {
                    row(posture["lock"] as? Bool == true, "passcode / Face ID")
                    row(posture["root"] as? Bool != true, "jailbreak " + ((posture["root"] as? Bool == true) ? "DETECTED" : "not detected"))
                    Text("iOS \(posture["os"] as? String ?? "?") · \(DeviceFacts.model())").font(.footnote).foregroundStyle(.secondary)
                    Text("net \(net["type"] as? String ?? "?")\((net["carrier"] as? String).map { " · " + $0 } ?? "") · vpn \(net["vpn"] as? String ?? "none") · ip \(net["ip"] as? String ?? "?")")
                        .font(.footnote).foregroundStyle(.secondary)
                    Text("App \(Reporter.appVersion)").font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Guard")
            .onAppear { posture = DeviceFacts.posture(); DispatchQueue.global().async { let n = DeviceFacts.network(); DispatchQueue.main.async { net = n } } }
        }
    }

    private func row(_ good: Bool, _ label: String) -> some View {
        HStack { Circle().fill(good ? Color.green : Color.orange).frame(width: 8, height: 8); Text(label) }
    }

    private func ago(_ t: TimeInterval) -> String {
        guard t > 0 else { return "never" }
        let d = Int(Date().timeIntervalSince1970 - t)
        if d < 60 { return "\(d) s ago" }; if d < 3600 { return "\(d / 60) min ago" }; if d < 86400 { return "\(d / 3600) h ago" }
        return "\(d / 86400) d ago"
    }
}

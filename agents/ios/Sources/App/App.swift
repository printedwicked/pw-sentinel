import SwiftUI
import BackgroundTasks

@main
struct PWSentinelApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var session = SessionState()

    var body: some Scene {
        WindowGroup {
            Group {
                if session.configured { MainView().environmentObject(session) }
                else { SetupView().environmentObject(session) }
            }
            .preferredColorScheme(.dark)
            .onOpenURL { url in
                // A dashboard link (…/admin/security/?key=…) opened with the app fills the key in.
                guard url.path.hasPrefix("/admin/security"),
                      let key = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "key" })?.value,
                      !key.isEmpty else { return }
                if let scheme = url.scheme, let host = url.host { Settings.baseURL = "\(scheme)://\(host)" }
                Keys.dashKey = key
                session.configured = true
            }
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        Reporter.registerBackgroundTask()
        Reporter.schedule()
        return true
    }
}

/// Whether the dashboard key is present; flips the root view.
final class SessionState: ObservableObject {
    @Published var configured: Bool = Keys.isConfigured
    @Published var setupNotice: String = ""
}

struct SetupView: View {
    @EnvironmentObject var session: SessionState
    @State private var base = Settings.baseURL
    @State private var key = Keys.dashKey
    @State private var error = ""

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    Image(systemName: "eye.circle.fill").font(.system(size: 80)).foregroundStyle(Color.accentColor).padding(.top, 32)
                    Text("PW Sentinel").font(.largeTitle.bold())
                    Text("The live dashboard, on your phone. Paste the dashboard key once; it is stored in the Keychain.")
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    if !session.setupNotice.isEmpty {
                        Text(session.setupNotice).font(.footnote).foregroundStyle(.red).padding(12)
                            .frame(maxWidth: .infinity).background(Color.red.opacity(0.12)).cornerRadius(10)
                    }
                    TextField("Site", text: $base).textContentType(.URL).keyboardType(.URL)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                    SecureField("Dashboard key", text: $key).textContentType(.password).textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                    if !error.isEmpty { Text(error).font(.footnote).foregroundStyle(.red) }
                    Button {
                        let k = key.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !k.isEmpty else { error = "Enter the dashboard key"; return }
                        Settings.baseURL = base; Keys.dashKey = k
                        session.setupNotice = ""; session.configured = true
                    } label: { Text("Open dashboard").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent)
                    Text("Tip: opening a dashboard link (…/admin/security/?key=…) with this app fills the key in automatically.")
                        .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
                .padding(28)
            }
            .background(Color(red: 0.02, green: 0.02, blue: 0.02))
        }
    }
}

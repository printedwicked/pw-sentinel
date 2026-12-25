import SwiftUI
import WebKit

/// The dashboard pages. Same rules as the Android app: anything on the site
/// stays inside, other hosts open in Safari, a 404 on a dashboard page means
/// the key was rejected and sends the app back to setup.
struct DashboardWebView: UIViewRepresentable {
    let url: URL
    @Binding var reloadToken: Int
    var onKeyRejected: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .default()
        cfg.allowsInlineMediaPlayback = true
        let wv = WKWebView(frame: .zero, configuration: cfg)
        wv.navigationDelegate = context.coordinator
        wv.allowsBackForwardNavigationGestures = true
        wv.isOpaque = false
        wv.backgroundColor = UIColor(red: 0.02, green: 0.02, blue: 0.02, alpha: 1)
        wv.scrollView.backgroundColor = wv.backgroundColor
        wv.customUserAgent = (wv.value(forKey: "userAgent") as? String ?? "") + " PWSentinelApp/iOS"
        let refresh = UIRefreshControl()
        refresh.addTarget(context.coordinator, action: #selector(Coordinator.refresh(_:)), for: .valueChanged)
        wv.scrollView.refreshControl = refresh
        context.coordinator.webView = wv
        wv.load(URLRequest(url: url))
        return wv
    }

    func updateUIView(_ wv: WKWebView, context: Context) {
        if context.coordinator.lastReload != reloadToken {
            context.coordinator.lastReload = reloadToken
            wv.reload()
        }
        if context.coordinator.lastURL != url {
            context.coordinator.lastURL = url
            wv.load(URLRequest(url: url))
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        let parent: DashboardWebView
        weak var webView: WKWebView?
        var lastReload = 0
        var lastURL: URL?
        init(_ p: DashboardWebView) { parent = p; lastURL = p.url }

        @objc func refresh(_ sender: UIRefreshControl) { webView?.reload() }

        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let to = navigationAction.request.url, let host = to.host else { decisionHandler(.allow); return }
            let base = URL(string: Settings.baseURL)?.host ?? "sentinel.example.com"
            let sameSite = host.caseInsensitiveCompare(base) == .orderedSame || host.caseInsensitiveCompare("www." + base) == .orderedSame
            if sameSite || navigationAction.targetFrame?.isMainFrame == false {
                decisionHandler(.allow)
            } else {
                UIApplication.shared.open(to)
                decisionHandler(.cancel)
            }
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
            if navigationResponse.isForMainFrame, let r = navigationResponse.response as? HTTPURLResponse,
               r.statusCode == 404, r.url?.path.hasPrefix("/admin/security") == true {
                decisionHandler(.cancel)
                DispatchQueue.main.async { self.parent.onKeyRejected() }
                return
            }
            decisionHandler(.allow)
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
        }
        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            webView.scrollView.refreshControl?.endRefreshing()
        }
    }
}

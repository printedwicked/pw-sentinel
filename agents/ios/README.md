# PW Sentinel — iOS

Native iOS counterpart of the Android app (not in this repository): the dashboard in a WKWebView
(Node / Live / Guard / Sites / Intel), dashboard key in the Keychain, and
reporting (posture, battery, network, opt-in location) to Sentinel's Devices page
through `hub/device.php` — the same wire protocol as Android.

**No DNS Guard yet on iOS.** The tunnel needs Apple's Network Extension
entitlement, which only a paid developer team gets. The project is laid out so a
`PWSentinelTunnel` extension target can be added when the paid account exists.

## Build (no Mac needed)
`.github/workflows/ios.yml` runs on GitHub's macOS runners for a pull request that touches `agents/ios/`, for a
`sentinel-ios-v*` tag, or by hand (Actions, Run workflow):
- **check** — simulator build, proves it compiles.
- **ipa** — unsigned `PW-Sentinel-ios-unsigned.ipa` as a workflow artifact (Actions → run → Artifacts).

### Install with a free Apple ID (until the paid team exists)
1. Download the artifact, unzip to get the `.ipa`.
2. On a Windows PC or Mac with the iPhone on USB: **Sideloadly** (sideloadly.io) → drop the `.ipa`,
   sign in with the *tester's own* Apple ID (free), Start. (AltStore works the same way.)
3. On the phone: Settings → General → VPN & Device Management → trust the Apple ID.
4. A free-ID install expires after **7 days**; repeat step 2 to re-sign. Three sideloaded apps max per free ID.

### With the paid team (later)
Run the workflow by hand with `testflight = true`. One-time setup:
- App Store Connect → Users and Access → Integrations → App Store Connect API → generate a key with
  the **Admin** role, download the `.p8` once.
- Repo secrets: `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8` (`base64 -w0 AuthKey_XXXX.p8`); repo variable `APPLE_TEAM_ID`. <!-- pragma: allowlist secret -->
- Create the app record once in App Store Connect (bundle id `com.example.pwsentinel`); the first
  archive registers the bundle id and provisioning with cloud-managed signing.
- Testers get a TestFlight invite by email; every later run uploads a new build and TestFlight
  updates their phones — that is the iOS remote-update channel.

## Local (if a Mac appears)
`brew install xcodegen && xcodegen generate && open PWSentinel.xcodeproj`

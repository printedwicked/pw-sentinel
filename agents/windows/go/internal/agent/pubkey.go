package agent

// the key that agent builds are signed with,
// and the update defaults. Format of the key and of <build>.sig: internal/updsig.
//
// UpdatePublicKey: empty means every build counts as unsigned. To make a key:
//
//	go run ./cmd/pw-sign keygen <path outside the repo>/pw-agent-signing.key
//
// and paste the public key it prints here (and into the Linux agent, its installer and
// Install-PWSentinelAgent.ps1: the same one-line base64 text in all four). A build can also
// carry it without a source edit:
//
//	go build -ldflags "-X github.com/printedwicked/pw-sentinel/agents/windows/go/internal/agent.UpdatePublicKey=<base64>"
//
// It is a var (not a const) only so that -X can set it.
var UpdatePublicKey = ""

// DefaultAllowUnsignedUpdates: config.json "allow_unsigned_updates" when the file does not say.
//
// Off: an unsigned build is refused. Turn it on only for a fleet you build without a signing key
// (it then accepts a build verified only by the sha256 from the hub reply). Whatever this says, a build whose
// .sig is there is checked against UpdatePublicKey (when one is compiled in) and refused if it
// does not verify.
const DefaultAllowUnsignedUpdates = false

// DefaultVPNRanges: config.json "vpn_ranges" when the file does not say. The gateway host must
// resolve inside these before any update is fetched: the VPN control server / Tailscale address ranges.
var DefaultVPNRanges = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

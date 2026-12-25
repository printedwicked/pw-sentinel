package updsig

// the signature format every agent shares.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	priv, file, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParsePrivateKey(file)
	if err != nil || !again.Equal(priv) {
		t.Fatalf("key file does not read back: %v", err)
	}
	pubText := EncodePublicKey(priv.Public().(ed25519.PublicKey))
	pub, err := ParsePublicKey(pubText)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("build bytes")
	sig := Sign(priv, data)
	if !strings.HasSuffix(string(sig), "\n") || len(strings.TrimSpace(string(sig))) != 88 {
		t.Fatalf("sig file should be one 88-char base64 line: %q", sig)
	}
	if err := Verify(pub, data, sig); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	if err := Verify(pub, []byte("build bytez"), sig); err != ErrBadSignature {
		t.Fatalf("changed data: %v", err)
	}
	if err := Verify(pub, data, []byte("AAAA")); err == nil {
		t.Fatalf("short signature accepted")
	}
	// the PEM body form (what openssl prints) is the same key
	pemBody := strings.Split(PublicKeyPEM(pub), "\n")[1]
	if p2, err := ParsePublicKey(pemBody); err != nil || !p2.Equal(pub) {
		t.Fatalf("PEM body form: %v", err)
	}
}

// RFC 8032 section 7.1, test 1: pure Ed25519, empty message. Pins the format to plain Ed25519
// over the raw bytes, which is what openssl pkeyutl -rawin checks on the Linux side.
func TestRFC8032Vector(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	wantPub, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	wantSig, _ := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	priv, err := ParsePrivateKey([]byte(base64.StdEncoding.EncodeToString(seed)))
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(wantPub)) {
		t.Fatal("public key differs from RFC 8032")
	}
	if got := strings.TrimSpace(string(Sign(priv, nil))); got != base64.StdEncoding.EncodeToString(wantSig) {
		t.Fatalf("signature differs from RFC 8032: %s", got)
	}
}

func TestParsePKCS8PEM(t *testing.T) {
	// what openssl genpkey -algorithm ed25519 writes for the RFC 8032 test-1 seed: the fixed
	// PKCS#8 prefix for Ed25519 plus the 32-byte seed, built here rather than kept as a literal
	der, _ := hex.DecodeString("302e020100300506032b657004220420" +
		"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")  // pragma: allowlist secret (RFC 8032 test vector)
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	priv, err := ParsePrivateKey(block)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(priv.Seed()) != "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60" {  // pragma: allowlist secret (RFC 8032 test vector)
		t.Fatal("wrong seed from PEM")
	}
}

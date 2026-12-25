// Package updsig: Ed25519 signatures on PW Sentinel agent builds.
//
// Updates can travel over plain HTTP, so a sha256 from the same reply proves nothing: whoever
// could answer as the gateway could hand out a build that runs as SYSTEM / root. Builds are
// signed on the build machine with a key that never leaves it, and the agents carry the
// public key and check the signature before they swap.
//
// One format for every agent and tool (Go agent, Linux agent, both installers, pw-sign):
//
//	public key   base64 (standard, padded) of the raw 32-byte Ed25519 public key, one line.
//	             The same text goes into internal/agent/pubkey.go (UpdatePublicKey), the
//	             Linux agent and its installer (UPDATE_PUBKEY) and Install-PWSentinelAgent.ps1
//	             ($UpdatePublicKey). For openssl, "MCowBQYDK2VwAyEA" + that text is the
//	             base64 body of the PEM "PUBLIC KEY" (the 12-byte SubjectPublicKeyInfo
//	             prefix is a whole number of base64 groups, so the two just concatenate).
//	private key  base64 of the 32-byte seed, one line, in a file outside git (pw-sign keygen).
//	             A PKCS#8 PEM from `openssl genpkey -algorithm ed25519` is read too.
//	signature    "<build file>.sig" beside the build: base64 of the 64-byte Ed25519
//	             signature over the raw file bytes (pure Ed25519, no pre-hash), one line
//	             plus "\n". Check one with openssl 3:
//	               openssl base64 -d -A -in FILE.sig > sig.bin
//	               openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in FILE -sigfile sig.bin
package updsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// SigSuffix: the signature sits beside the build as <file>.sig.
const SigSuffix = ".sig"

// spkiPrefix: base64 of the DER SubjectPublicKeyInfo header for an Ed25519 key.
const spkiPrefix = "MCowBQYDK2VwAyEA"

// ErrBadSignature: the .sig does not match the file under this key.
var ErrBadSignature = errors.New("signature does not verify")

// ParsePublicKey reads the one-line base64 public key (the PEM body form is accepted too).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.Join(strings.Fields(s), "")
	s = strings.TrimPrefix(s, spkiPrefix)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("public key: want base64 of 32 bytes")
	}
	return ed25519.PublicKey(b), nil
}

// EncodePublicKey: the one-line form agents carry.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// PublicKeyPEM: the same key as openssl wants it (-pubin -inkey pub.pem).
func PublicKeyPEM(pub ed25519.PublicKey) string {
	return "-----BEGIN PUBLIC KEY-----\n" + spkiPrefix + EncodePublicKey(pub) + "\n-----END PUBLIC KEY-----\n"
}

// GenerateKey: a new signing key and the file content for it (base64 seed + "\n").
func GenerateKey() (ed25519.PrivateKey, []byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, []byte(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"), nil
}

// ParsePrivateKey reads a key file: base64 seed (32 bytes) or full key (64), or a PKCS#8 PEM.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "-----BEGIN") {
		blk, _ := pem.Decode([]byte(s))
		if blk == nil {
			return nil, errors.New("private key: bad PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		if p, ok := k.(ed25519.PrivateKey); ok {
			return p, nil
		}
		return nil, errors.New("private key: PEM is not an Ed25519 key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, errors.New("private key: want base64")
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize]), nil
	}
	return nil, errors.New("private key: want a 32-byte seed")
}

// Sign returns the .sig file content for data.
func Sign(priv ed25519.PrivateKey, data []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n")
}

// Verify checks a .sig file's content against data. Whitespace around the base64 is ignored.
func Verify(pub ed25519.PublicKey, data, sigFile []byte) error {
	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(sigFile)), ""))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("signature file is not base64 of 64 bytes")
	}
	if !ed25519.Verify(pub, data, sig) {
		return ErrBadSignature
	}
	return nil
}

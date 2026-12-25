// pw-sign: signs PW Sentinel agent builds with Ed25519 (formats: internal/updsig).
//
// agents only take a build whose <file>.sig
// verifies against the public key compiled into them. This makes the key and the .sig files.
// Run it on the build machine; the private key never goes into git or onto the server.
//
//	pw-sign keygen KEYFILE        a new signing key -> KEYFILE (refuses to overwrite); prints the
//	                              public key to paste into the agents
//	pw-sign sign FILE...          writes FILE.sig beside each FILE. The key comes from env
//	                              PW_AGENT_SIGNING_KEY_FILE (a path) or PW_AGENT_SIGNING_KEY (the
//	                              key itself, base64 seed)
//	pw-sign pubkey                the public key of the signing key in the env
//	pw-sign verify PUBKEY FILE... checks FILE.sig against PUBKEY (the one-line base64)
//
// Usual run (from agents/windows/go):
//
//	go run ./cmd/pw-sign keygen ~/keys/pw-agent-signing.key
//	PW_AGENT_SIGNING_KEY_FILE=~/keys/pw-agent-signing.key ../build.sh   # build.sh signs every build
package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/printedwicked/pw-sentinel/agents/windows/go/internal/updsig"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		if len(os.Args) != 3 {
			usage()
		}
		err = keygen(os.Args[2])
	case "sign":
		if len(os.Args) < 3 {
			usage()
		}
		err = sign(os.Args[2:])
	case "pubkey":
		var priv ed25519.PrivateKey
		if priv, err = envKey(); err == nil {
			fmt.Println(updsig.EncodePublicKey(priv.Public().(ed25519.PublicKey)))
		}
	case "verify":
		if len(os.Args) < 4 {
			usage()
		}
		err = verify(os.Args[2], os.Args[3:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pw-sign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  pw-sign keygen KEYFILE          new signing key -> KEYFILE; prints the public key
  pw-sign sign FILE...            FILE.sig beside each (key: PW_AGENT_SIGNING_KEY_FILE or PW_AGENT_SIGNING_KEY)
  pw-sign pubkey                  public key of the signing key in the env
  pw-sign verify PUBKEY FILE...   check FILE.sig against PUBKEY`)
	os.Exit(2)
}

func keygen(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s exists; not overwriting a signing key", path)
	}
	priv, file, err := updsig.GenerateKey()
	if err != nil {
		return err
	}
	// O_EXCL: never clobber, even if the file appeared since the check above
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(file); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pub := updsig.EncodePublicKey(priv.Public().(ed25519.PublicKey))
	fmt.Printf(`signing key written to %s
Keep it OUTSIDE the repo (and off the server), backed up somewhere safe; on Windows, limit the
file to your own account. Anyone with it can sign a build every agent will run.

Public key (paste the same line into all four):
  %s

  agents/windows/go/internal/agent/pubkey.go     var UpdatePublicKey = "..."
  agents/linux/pw-sentinel-agent.sh              UPDATE_PUBKEY='...'
  agents/linux/install.sh                        UPDATE_PUBKEY='...'
  agents/windows/legacy/Install-PWSentinelAgent.ps1  $UpdatePublicKey = '...'

As PEM (openssl pkeyutl -verify -pubin -inkey pub.pem -rawin ...):
%s`, path, pub, updsig.PublicKeyPEM(priv.Public().(ed25519.PublicKey)))
	return nil
}

// envKey: the signing key from PW_AGENT_SIGNING_KEY_FILE (path) or PW_AGENT_SIGNING_KEY (value).
func envKey() (ed25519.PrivateKey, error) {
	if p := strings.TrimSpace(os.Getenv("PW_AGENT_SIGNING_KEY_FILE")); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return updsig.ParsePrivateKey(b)
	}
	if v := strings.TrimSpace(os.Getenv("PW_AGENT_SIGNING_KEY")); v != "" {
		return updsig.ParsePrivateKey([]byte(v))
	}
	return nil, errors.New("no signing key: set PW_AGENT_SIGNING_KEY_FILE (path) or PW_AGENT_SIGNING_KEY")
}

func sign(files []string) error {
	priv, err := envKey()
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		sig := updsig.Sign(priv, data)
		if err := updsig.Verify(pub, data, sig); err != nil { // belt and braces
			return fmt.Errorf("%s: %v", f, err)
		}
		if err := os.WriteFile(f+updsig.SigSuffix, sig, 0o644); err != nil {
			return err
		}
		fmt.Printf("signed %s\n", f)
	}
	return nil
}

func verify(pubText string, files []string) error {
	pub, err := updsig.ParsePublicKey(pubText)
	if err != nil {
		return err
	}
	bad := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err == nil {
			var sig []byte
			if sig, err = os.ReadFile(f + updsig.SigSuffix); err == nil {
				err = updsig.Verify(pub, data, sig)
			}
		}
		if err != nil {
			fmt.Printf("BAD  %s: %v\n", f, err)
			bad++
			continue
		}
		fmt.Printf("ok   %s\n", f)
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d did not verify", bad, len(files))
	}
	return nil
}

//go:build linux

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeACMEMapKeepsOriginalOnMismatchedInputAndRevocation(t *testing.T) {
	base := t.TempDir()
	private := filepath.Join(base, "input")
	target := filepath.Join(base, "output")
	for _, d := range []string{private, target} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := frontendSyntheticMaterial(t)
	raw, _ := json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(key)})
	source := filepath.Join(private, "tls.json")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, chain, err := managementTLSMaterial(raw, "business.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificateHash(chain[0].Raw)
	active := &ManagementTLS{last: sha256.Sum256(raw), leaf: sha256.Sum256(chain[0].Raw), expiry: time.Now().Add(time.Hour)}
	publish := func(approved bool) error {
		return publishNativeACMEPair(t.Context(), target, source, "business.test", leaf, active, func() bool { return approved })
	}
	if err = publish(true); err != nil || readMappedFixturePair(target) != leaf {
		t.Fatal("original pair unavailable", err)
	}
	old, err := os.ReadFile(filepath.Join(target, "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(source, append(append([]byte(nil), raw...), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err = publish(true); err == nil {
		t.Fatal("non-active source accepted")
	}
	if err = os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = publish(false); err == nil {
		t.Fatal("withdrawn mapping accepted")
	}
	if err = os.Chmod(target, 0755); err != nil {
		t.Fatal(err)
	}
	if err = publish(true); err == nil {
		t.Fatal("non-private output accepted")
	}
	now, err := os.ReadFile(filepath.Join(target, "current.json"))
	if err != nil || !bytes.Equal(old, now) || mappedFixtureGenerations(target) != 1 {
		t.Fatal("prior generation was disturbed", err)
	}
}

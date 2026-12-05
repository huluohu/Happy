//go:build happy_m25_native_proof

package core

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

// Direct transfer between the two exact ordered local test packages, not a
// public import mode. Pin established immediately from actual observed commit.
func saveMovedHTTPJoinFixture(t *testing.T, out, source string, b initialFolderGuardBinding, checkpoint []byte, chosen fb.NativeCreateReceipt, publication []byte, published fb.Receipt,
	move fb.NativeCombinedMoveReceipt, current [32]byte, init folderTerminalReceiptProof, review string) {
	t.Helper()
	target := filepath.Join(out, "native")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(target, privateFileRootName), 0700); err != nil {
		t.Fatal(err)
	}
	copy := func(rel string) []byte {
		t.Helper()
		raw := privateTestBytes(t, filepath.Join(source, rel))
		privateTestWrite(t, filepath.Join(target, rel), raw)
		return raw
	}
	main := copy("state.json")
	copy("state.json.identity-required")
	copy("state.json.lock")
	index := copy(filepath.Join(privateFileRootName, "index.json"))
	if sha256.Sum256(index) != current {
		t.Fatal("native current mismatch")
	}
	files, err := os.ReadDir(filepath.Join(source, privateFileRootName))
	if err != nil {
		t.Fatal(err)
	}
	payloads := 0
	for _, f := range files {
		if f.Name() == "index.json" {
			continue
		}
		if f.IsDir() || len(f.Name()) != 34 || f.Name()[:2] != "b-" {
			t.Fatal("out of fixture scope")
		}
		copy(filepath.Join(privateFileRootName, f.Name()))
		payloads++
	}
	if payloads != 1 {
		t.Fatal("fixture not one owned publication")
	}
	m := movedReadManifest{"moved-v3-read-only", sha256.Sum256(main), current, b, review, init, move.ID}
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, filepath.Join(target, movedReadManifestName), raw)
	for _, n := range []string{"mutable", "mutable-fault"} {
		mutable := filepath.Join(out, n)
		if e = os.Mkdir(mutable, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.Mkdir(filepath.Join(mutable, privateFileRootName), 0700); e != nil {
			t.Fatal(e)
		}
		for _, f := range []string{"state.json", "state.json.identity-required", "state.json.lock"} {
			privateTestWrite(t, filepath.Join(mutable, f), privateTestBytes(t, filepath.Join(target, f)))
		}
		for _, f := range files {
			if f.Name() != "index.json" {
				rel := filepath.Join(privateFileRootName, f.Name())
				privateTestWrite(t, filepath.Join(mutable, rel), privateTestBytes(t, filepath.Join(target, rel)))
			}
		}
		privateTestWrite(t, filepath.Join(mutable, privateFileRootName, "index.json"), publication)

	}
	data, e := json.Marshal(MovedHTTPProofAnchor{sha256.Sum256(raw), checkpoint, publication, chosen, published, move})
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, filepath.Join(out, "independent-proof.json"), data)
}

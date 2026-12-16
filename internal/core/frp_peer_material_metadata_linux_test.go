//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFRPPeerMetadataRejectsUnsafeMaterialBeforeApproval(t *testing.T) {
	for _, name := range []string{"missing", "empty", "mode", "symlink", "hard-link", "oversize", "wrong-owner", "replacement"} {
		t.Run(name, func(t *testing.T) {
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			for _, entry := range frpPeerMaterialEntries(false) {
				// No real certs, keys or tokens: this boundary reads metadata only.
				if err := os.WriteFile(filepath.Join(path, entry.name), []byte("synthetic fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			uid := uint64(os.Geteuid())
			token := filepath.Join(path, "token")
			switch name {
			case "missing":
				err = os.Remove(token)
			case "empty":
				err = os.Truncate(token, 0)
			case "mode":
				err = os.Chmod(token, 0640)
			case "symlink", "hard-link":
				if err = os.Remove(token); err == nil && name == "symlink" {
					err = os.Symlink("ca.pem", token)
				} else if err == nil {
					err = os.Link(filepath.Join(path, "ca.pem"), token)
				}
			case "oversize":
				err = os.Truncate(token, 66)
			case "wrong-owner":
				uid++
			}
			if err != nil {
				t.Fatal(err)
			}
			proof, err := HoldFRPOrdinaryMaterialMetadata(root, uid)
			if name != "replacement" {
				if err == nil || proof != nil {
					t.Fatal("unsafe metadata admitted")
				}
				return
			}
			if err != nil || proof == nil || !proof.Current() {
				t.Fatal("ordinary material without visitor-secret was not accepted", err)
			}
			defer proof.Close()
			// The replacement has identical bytes, owner, permissions and length.
			stage := filepath.Join(path, "stage")
			if err := os.WriteFile(stage, []byte("synthetic fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(stage, token); err != nil {
				t.Fatal(err)
			}
			if proof.Current() {
				t.Fatal("held metadata accepted a replaced inode")
			}
		})
	}
}

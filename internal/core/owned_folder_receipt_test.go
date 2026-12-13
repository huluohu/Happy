//go:build linux || darwin

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// Exercise only the durable registration publisher, not an actual media mount.
func TestMountedFolderRegistrationReceiptPublisher(t *testing.T) {
	for _, mode := range []string{"ok", "same-bytes", "different-bytes", "changed-lock", "in-place", "interrupted", "already-exists"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			c, err := OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			raw := []byte("private registration fixture")
			path := filepath.Join(dir, ownedFolderRegistrationName)
			if mode == "already-exists" {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			c.fault = func(stage string) error {
				if stage != "folders.registration-published" {
					t.Fatal("wrong stage")
				}
				if other, e := lockState(filepath.Join(dir, "state.json")); e == nil {
					other.Close()
					t.Fatal("state lease released during publication")
				}
				dst := path
				data := raw
				switch mode {
				case "interrupted":
					return os.ErrClosed
				case "in-place":
					if err := os.WriteFile(path, bytes.Repeat([]byte("x"), len(raw)), 0600); err != nil {
						t.Fatal(err)
					}
					return nil
				case "same-bytes":
				case "different-bytes":
					data = []byte("different")
				case "changed-lock":
					dst = filepath.Join(dir, "state.json.lock")
					data = nil
				default:
					return nil
				}
				replacement := filepath.Join(dir, "replacement")
				if err := os.WriteFile(replacement, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, dst); err != nil {
					t.Fatal(err)
				}
				return nil
			}
			var digest string
			err = c.publishFolderRegistration(raw, &digest)
			stored, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if mode != "ok" {
				if err == nil || digest != "" {
					t.Fatal("unconfirmed or existing registration returned receipt")
				}
				if mode == "interrupted" && !bytes.Equal(stored, raw) {
					t.Fatal("published registration lost on interruption")
				}
				if mode == "different-bytes" && !bytes.Equal(stored, []byte("different")) {
					t.Fatal("replacement changed")
				}
				return
			}
			expected := sha256.Sum256(raw)
			if err != nil || digest != hex.EncodeToString(expected[:]) || !bytes.Equal(stored, raw) {
				t.Fatal("missing initial digest", err)
			}
			var replay string
			if err := c.publishFolderRegistration(raw, &replay); err == nil || replay != "" {
				t.Fatal("reissued from existing registration")
			}
		})
	}
}

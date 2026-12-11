package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func properStatus() string {
	return "Name:\ttest\nUid:\t1000 1000 1000 1000\nGid:\t1000 1000 1000 1000\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n" +
		"CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
}
func TestLinuxLaunchCredentialScope(t *testing.T) {
	if err := checkCustody(properStatus(), 1000, 1000); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"real root":                    strings.Replace(properStatus(), "Uid:\t1000 1000", "Uid:\t0 1000", 1),
		"saved root":                   strings.Replace(properStatus(), "Uid:\t1000 1000 1000 1000", "Uid:\t1000 1000 0 1000", 1),
		"fs GID root":                  strings.Replace(properStatus(), "Gid:\t1000 1000 1000 1000", "Gid:\t1000 1000 1000 0", 1),
		"permitted capability":         strings.Replace(properStatus(), "CapPrm:\t0000000000000000", "CapPrm:\t0000000000000001", 1),
		"effective capability":         strings.Replace(properStatus(), "CapEff:\t0000000000000000", "CapEff:\t0000000000000001", 1),
		"ambient capability":           strings.Replace(properStatus(), "CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001", 1),
		"inherited capability":         strings.Replace(properStatus(), "CapInh:\t0000000000000000", "CapInh:\t0000000000000001", 1),
		"missing bound":                strings.Replace(properStatus(), "CapBnd:\t000001ffffffffff\n", "", 1),
		"malformed bound":              strings.Replace(properStatus(), "CapBnd:\t000001ffffffffff", "CapBnd:\tbad", 1),
		"unexpected privilege on exec": strings.Replace(properStatus(), "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"duplicate":                    properStatus() + "NoNewPrivs:\t1\n",
	}
	for k, s := range cases {
		t.Run(k, func(t *testing.T) {
			if checkCustody(s, 1000, 1000) == nil {
				t.Fatal("unqualified custody accepted")
			}
		})
	}
}
func TestOwnerEvidencePinnedAcrossRead(t *testing.T) {
	for _, mode := range []string{"steady", "reviewed digest changed", "state rewritten in place", "policy replaced same bytes", "marker replaced same bytes", "marker removed", "legacy token appeared", "new pending journal", "named data directory swapped"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "app")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			inputs := []string{"state.json", "state.json.identity-required", "password-policy.json"}
			contents := []string{"exact owner bytes", "happy-identity-required-v1\n", "reviewed policy"}
			for i, n := range inputs {
				if err := os.WriteFile(filepath.Join(dir, n), []byte(contents[i]), 0600); err != nil {
					t.Fatal(err)
				}
			}
			pin := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
			expected := ownerPins{State: pin(contents[0]), Marker: pin(contents[1]), Policy: pin(contents[2])}
			if mode == "reviewed digest changed" {
				expected.State = pin("stale")
			}
			f, err := openDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			called := false
			err = withOwnerFiles(dir, f, os.Geteuid(), expected, func() error {
				called = true
				switch mode {
				case "steady", "reviewed digest changed":
					return nil
				case "state rewritten in place":
					return os.WriteFile(filepath.Join(dir, inputs[0]), []byte("replacement owner"), 0600)
				case "marker removed":
					return os.Remove(filepath.Join(dir, inputs[1]))
				case "legacy token appeared":
					return os.WriteFile(filepath.Join(dir, "access-token"), []byte("never allowed"), 0600)
				case "new pending journal":
					return os.WriteFile(filepath.Join(dir, "state.json.identity-pending"), []byte("pending"), 0600)
				case "marker replaced same bytes", "policy replaced same bytes":
					i := 1
					if mode == "policy replaced same bytes" {
						i = 2
					}
					tmp := filepath.Join(dir, "replacement")
					if err := os.WriteFile(tmp, []byte(contents[i]), 0600); err != nil {
						return err
					}
					return os.Rename(tmp, filepath.Join(dir, inputs[i]))
				case "named data directory swapped":
					if err := os.Rename(dir, dir+"-old"); err != nil {
						return err
					}
					return os.Mkdir(dir, 0700)
				}
				return nil
			})
			if (err == nil) != (mode == "steady") {
				t.Fatalf("failed to preserve read custody: mode=%s result=%v", mode, err)
			}
			if called == (mode == "reviewed digest changed") {
				t.Fatal("stale plan must stop before invoking inspection")
			}
		})
	}
}

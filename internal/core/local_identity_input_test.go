package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalPrivateInputIsExactBoundedAndNotASubstituteForCustody(t *testing.T) {
	valid := `{"username":"isolated-owner","displayName":"Isolated owner","newPassword":"` + localSyntheticPassword + `","confirmPassword":"` + localSyntheticPassword + `"}`
	for _, kind := range []string{"valid", "duplicate", "unknown", "case", "null", "surrogate", "different", "oversize", "mode", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "state.json")
			input := filepath.Join(dir, "input.json")
			raw := valid
			switch kind {
			case "duplicate":
				raw = strings.Replace(valid, `"username":`, `"username":"duplicate-owner","username":`, 1)
			case "unknown":
				raw = strings.Replace(valid, `"username":`, `"role":"owner","username":`, 1)
			case "case":
				raw = strings.Replace(valid, `"username"`, `"Username"`, 1)
			case "null":
				raw = strings.Replace(valid, `"displayName":"Isolated owner"`, `"displayName":null`, 1)
			case "surrogate":
				raw = strings.Replace(valid, `Isolated owner`, `\ud800`, 1)
			case "different":
				raw = strings.Replace(valid, `"confirmPassword":"`+localSyntheticPassword+`"`, `"confirmPassword":"different isolated fixture"`, 1)
			case "oversize":
				raw = strings.Repeat("x", 8193)
			}
			if e := os.WriteFile(input, []byte(raw), 0600); e != nil {
				t.Fatal(e)
			}
			if kind == "mode" {
				os.Chmod(input, 0644)
			}
			if kind == "symlink" {
				alias := filepath.Join(dir, "alias.json")
				os.Symlink(input, alias)
				input = alias
			}
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_, e = c.PreviewFile("initialize", input)
			if kind == "valid" && e != nil || kind != "valid" && e == nil {
				t.Fatal("private input boundary", kind, e)
			}
			if _, e = os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("input parsing persisted identity", e)
			}
		})
	}
}

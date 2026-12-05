//go:build linux

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTerminalNativeProfilePrivateExactInput(t *testing.T) {
	dir := localPrivateDir(t)
	file := filepath.Join(dir, "terminal.json")
	value := map[string]any{"version": 1, "profiles": []any{map[string]any{"name": "upper", "executable": "/usr/bin/tr", "args": []string{"a-z", "A-Z"}, "directory": dir}}, "limits": map[string]any{"durationSeconds": 10, "inputBytes": 4096, "outputBytes": 4096}}
	raw, _ := json.Marshal(value)
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	m, e := LoadTerminalManager(file)
	if e != nil {
		t.Fatal(e)
	}
	m.Close()
	for _, bad := range []string{`null`, `{"version":1,"profiles":[],"limits":null}`, `{"Version":1,"profiles":[],"limits":{}}`, string(raw[:len(raw)-1]) + `,"version":1}`, `{"version":1,"profiles":[null],"limits":{"durationSeconds":10,"inputBytes":4096,"outputBytes":4096}}`} {
		if e := os.WriteFile(file, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if m, e := LoadTerminalManager(file); e == nil {
			m.Close()
			t.Fatalf("accepted %s", bad)
		}
	}
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(file, 0644); e != nil {
		t.Fatal(e)
	}
	if m, e := LoadTerminalManager(file); e == nil {
		m.Close()
		t.Fatal("public input accepted")
	}
}

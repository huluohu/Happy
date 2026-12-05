package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const syntheticPolicyShape = `{"version":1,"source":"fixture-declaration-a","license":"fixture-declaration-b","entries":["fixture-row-a","fixture-row-b"]}`

func TestPasswordPolicyCheckReportsOnlyStatusAndEntryCount(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("existing private file loader supports Linux and macOS")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "fixture-policy.json")
	if e := os.WriteFile(path, []byte(syntheticPolicyShape), 0600); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	if e := runPasswordPolicyCheck([]string{"--file", path}, &out); e != nil {
		t.Fatal(e)
	}
	if out.String() != "{\"status\":\"valid\",\"entryCount\":2}\n" {
		t.Fatal("unexpected summary shape")
	}
}

func TestPasswordPolicyCheckInvalidModesAndFilesDoNotExposeDetails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invalid-fixture-policy.json")
	if e := os.WriteFile(path, []byte(`{"version":1,"source":"fixture-declaration","license":"","entries":["fixture-row"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{
		{},
		{"--file"},
		{"--file", ""},
		{"--file", "--data"},
		{"--file", path, "--data", filepath.Join(dir, "not-state")},
		{"--file", path},
		{"--file", filepath.Join(dir, "absent")},
	} {
		var out bytes.Buffer
		if e := runPasswordPolicyCheck(args, &out); e == nil || e.Error() != "password_policy_unavailable" || out.Len() != 0 {
			t.Fatal("invalid input must return only the fixed error")
		}
	}
}

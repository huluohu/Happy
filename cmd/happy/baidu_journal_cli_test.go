//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestBaiduJournalCLIInitializesFreshRootOnly(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(root, "fresh")
	if err := os.Mkdir(fresh, 0700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBaiduJournal([]string{"--init-new", fresh}, &out); err != nil {
		t.Fatal(err)
	}
	var p struct {
		Directory   string `json:"uploadJournalDirectory"`
		Identity    string `json:"uploadJournalIdentity"`
		Fingerprint string `json:"uploadJournalFingerprint"`
	}
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.Directory != fresh || len(p.Identity) != 64 || len(p.Fingerprint) != 64 {
		t.Fatalf("expected a private-profile configuration fragment, got %d bytes, error %v", out.Len(), err)
	}
	marker := filepath.Join(fresh, "baidu-journal.identity")
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != p.Identity+"\n" {
		t.Fatal("marker does not match returned identity", err)
	}
	st, err := os.Stat(marker)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("marker is not private", err)
	}
	out.Reset()
	if err := runBaiduJournal([]string{"--fingerprint", fresh}, &out); err != nil || strings.TrimSpace(out.String()) != p.Fingerprint {
		t.Fatal("existing read-only fingerprint command does not match the new receipt", err)
	}
	out.Reset()
	if err := runBaiduJournal([]string{"--init-new", fresh}, &out); err == nil || out.Len() != 0 {
		t.Fatal("repeat initialization must refuse silently")
	}
	if got, err := os.ReadFile(marker); err != nil || !bytes.Equal(got, content) {
		t.Fatal("repeat initialization changed the marker", err)
	}
}

func TestBaiduJournalCLIRejectsHistoricalAndUntrustedRoots(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	history := filepath.Join(root, "history")
	if err := os.Mkdir(history, 0700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(history, "baidu-old.attempt")
	if err := os.WriteFile(old, []byte("existing record"), 0600); err != nil {
		t.Fatal(err)
	}
	broad := filepath.Join(root, "broad")
	if err := os.Mkdir(broad, 0755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(history, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{history, broad, alias, filepath.Join(root, "missing"), "relative"} {
		var out bytes.Buffer
		if err := runBaiduJournal([]string{"--init-new", path}, &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe root was initialized")
		}
	}
	if got, err := os.ReadFile(old); err != nil || string(got) != "existing record" {
		t.Fatal("old attempt changed", err)
	}
	if _, err := os.Lstat(filepath.Join(history, "baidu-journal.identity")); !os.IsNotExist(err) {
		t.Fatal("historical root was re-marked", err)
	}
}

func TestBaiduJournalCLIConcurrentInitHasOneReceipt(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	const runs = 8
	ok := make(chan bool, runs)
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			err := runBaiduJournal([]string{"--init-new", root}, &out)
			ok <- err == nil && out.Len() > 0
		}()
	}
	wg.Wait()
	close(ok)
	successes := 0
	for yes := range ok {
		if yes {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("wanted one successful receipt, got %d", successes)
	}
}

func TestBaiduJournalCLIHelpDoesNotInitialize(t *testing.T) {
	var out bytes.Buffer
	if err := runBaiduJournal([]string{"--help"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, help := range []string{"--init-new", "--fingerprint", "empty", "Do not remove an existing marker"} {
		if !strings.Contains(out.String(), help) {
			t.Fatalf("missing help text %q", help)
		}
	}
}

func TestBaiduJournalCLISetupFailureIsNotAnUploadAttempt(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	historic := filepath.Join(root, "historic")
	if err := os.Mkdir(historic, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(historic, "previous"), []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(root, "missing"): "existing private directory",
		historic:                       "journal directory is not empty",
	} {
		var out bytes.Buffer
		e := runBaiduJournal([]string{"--init-new", path}, &out)
		if e == nil || !strings.Contains(e.Error(), want) || strings.Contains(e.Error(), "prior durable attempt") || out.Len() != 0 {
			t.Fatalf("expected no receipt and an actionable setup error %q, got %v", want, e)
		}
	}
}

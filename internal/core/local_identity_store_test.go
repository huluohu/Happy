package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func localPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}

const localEmptyState = `{"writeBlocked":false,"snapshots":[],"schema":2,"version":0,"appliedVersion":0,"services":[],"jobs":[],"audit":[],"runtime":null,"idempotencyKeys":{}}`

func TestLocalIdentityOpenIsPrivateExclusiveAndDoesNotCreateState(t *testing.T) {
	dir := localPrivateDir(t)
	path := filepath.Join(dir, "state.json")
	local, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("offline open wrote state", e)
	}
	if _, e = Open(path); e == nil {
		t.Fatal("offline custody did not hold shared lock")
	}
	if _, e = OpenLocalIdentity(path, nil); e == nil {
		t.Fatal("two custodians")
	}
	local.Close()
	again, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal("lock not released", e)
	}
	again.Close()
}
func TestLocalIdentityOpenRejectsUnsafeStateAndDirectory(t *testing.T) {
	for _, kind := range []string{"directory-mode", "file-mode", "symlink", "hardlink", "oversize", "nonregular"} {
		t.Run(kind, func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "state.json")
			switch kind {
			case "directory-mode":
				os.Chmod(dir, 0755)
			case "file-mode":
				os.WriteFile(path, []byte(localEmptyState), 0644)
			case "symlink":
				os.WriteFile(filepath.Join(dir, "target"), []byte(localEmptyState), 0600)
				os.Symlink("target", path)
			case "hardlink":
				os.WriteFile(filepath.Join(dir, "target"), []byte(localEmptyState), 0600)
				os.Link(filepath.Join(dir, "target"), path)
			case "oversize":
				os.WriteFile(path, []byte(strings.Repeat("x", stateMaxBytes+1)), 0600)
			case "nonregular":
				os.Mkdir(path, 0700)
			}
			local, e := OpenLocalIdentity(path, nil)
			if e == nil {
				local.Close()
				t.Fatal("unsafe custody accepted", kind)
			}
		})
	}
}
func TestLocalIdentityOfflineKeepsSavedEnabledListenerStopped(t *testing.T) {
	g := openTest(t)
	saved := spec(t)
	saved.Enabled = true
	plan, e := g.Preview(owner, saved)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "offline-seed-service"); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	if e = os.Chmod(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	local, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	conn, e := net.DialTimeout("tcp4", saved.Listen, 100*time.Millisecond)
	if e == nil {
		conn.Close()
		t.Fatal("offline constructor restored listener")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("offline constructor rewrote source", e)
	}
}

func TestLocalIdentityOpenExistingValidSourceNoRewrite(t *testing.T) {
	dir := localPrivateDir(t)
	path := filepath.Join(dir, "state.json")
	if e := os.WriteFile(path, []byte(localEmptyState), 0600); e != nil {
		t.Fatal(e)
	}
	local, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != localEmptyState {
		t.Fatal("source rewritten", e)
	}
}

func TestLocalIdentityOpenRejectsWritableAncestorAndUserAlias(t *testing.T) {
	for _, kind := range []string{"writable-parent", "user-alias"} {
		t.Run(kind, func(t *testing.T) {
			parent := localPrivateDir(t)
			safe := filepath.Join(parent, "safe")
			if e := os.Mkdir(safe, 0700); e != nil {
				t.Fatal(e)
			}
			child := filepath.Join(safe, "child")
			if e := os.Mkdir(child, 0700); e != nil {
				t.Fatal(e)
			}
			chosen := child
			if kind == "writable-parent" {
				if e := os.Chmod(safe, 0777); e != nil {
					t.Fatal(e)
				}
			} else {
				alias := filepath.Join(parent, "alias")
				if e := os.Symlink(safe, alias); e != nil {
					t.Fatal(e)
				}
				chosen = filepath.Join(alias, "child")
			}
			local, e := OpenLocalIdentity(filepath.Join(chosen, "state.json"), nil)
			if e == nil {
				local.Close()
				t.Fatal("untrusted original ancestry accepted", kind)
			}
		})
	}
}

func TestLocalIdentityCapabilityGenericProjectionIsRedacted(t *testing.T) {
	dir := localPrivateDir(t)
	local, e := OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	for _, value := range []any{local, *local} {
		raw, e := json.Marshal(value)
		if e != nil || string(raw) != "{}" {
			t.Fatal("local custody serialized")
		}
		if fmt.Sprintf("%+v", value) != "[private local identity custody]" || fmt.Sprintf("%#v", value) != "[private local identity custody]" {
			t.Fatal("local custody formatted private fields")
		}
	}
}

func TestLocalIdentityExistingCorruptOrMissingSchemaNeverBecomesFreshEnrollment(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `{"schema":0}`, `{"schema":2,"schema":2}`, `{"schema":3}`, localEmptyState + `{}`, "{\xff}"} {
		path := filepath.Join(localPrivateDir(t), "state.json")
		if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		c, e := OpenLocalIdentity(path, nil)
		if e == nil {
			c.Close()
			t.Fatal("corrupt existing state admitted as a fresh store")
		}
		got, e := os.ReadFile(path)
		if e != nil || string(got) != raw {
			t.Fatal("rejected state was modified", e)
		}
	}
}

func TestLocalIdentityNestedGenericFormattingDoesNotExpandPrivateBuffers(t *testing.T) {
	c, e := OpenLocalIdentity(filepath.Join(localPrivateDir(t), "state.json"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	needle := []byte("synthetic private custody buffer fixture")
	c.source = append([]byte{}, needle...)
	c.pending = append([]byte{}, needle...)
	wrapped := struct{ private LocalIdentity }{*c}
	for _, pattern := range []string{"%+v", "%#v"} {
		result := fmt.Sprintf(pattern, wrapped)
		if strings.Contains(result, string(needle)) || strings.Contains(result, fmt.Sprintf("%v", needle)) || strings.Contains(result, "source:") {
			t.Fatal("nested diagnostic expanded private custody")
		}
	}
}

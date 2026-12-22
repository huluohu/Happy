package firstrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}

func TestTicketRoundTripAndNormalization(t *testing.T) {
	dir := privateTempDir(t)
	if code, e := Load(dir); e != nil || code != "" {
		t.Fatalf("absent ticket = %q, %v", code, e)
	}
	code, e := NewCode()
	if e != nil || len(code) != 35 || len(strings.ReplaceAll(code, "-", "")) != 32 {
		t.Fatalf("code = %q, %v", code, e)
	}
	for _, r := range code {
		if r == '-' || strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", r) {
			continue
		}
		t.Fatalf("code contains %q", r)
	}
	other, e := NewCode()
	if e != nil || other == code {
		t.Fatalf("codes repeat: %q", code)
	}
	if e = Store(dir, code); e != nil {
		t.Fatal(e)
	}
	info, e := os.Lstat(filepath.Join(dir, TicketName))
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("ticket mode = %v, %v", info.Mode(), e)
	}
	loaded, e := Load(dir)
	if e != nil || loaded != code {
		t.Fatalf("loaded = %q, %v", loaded, e)
	}
	if e = Store(dir, other); e == nil || e.Error() != "first_run_ticket_exists" {
		t.Fatalf("second store = %v", e)
	}
	if e = Store(dir, "not a code"); e == nil || e.Error() != "first_run_ticket_invalid" {
		t.Fatalf("invalid store = %v", e)
	}
	if e = Remove(dir); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(dir, TicketName)); !os.IsNotExist(e) {
		t.Fatalf("ticket remains after removal: %v", e)
	}
	if e = Remove(dir); e != nil {
		t.Fatalf("removing an absent ticket = %v", e)
	}
}

func TestTicketNormalizeAcceptsTypedVariantsOnly(t *testing.T) {
	code, e := NewCode()
	if e != nil {
		t.Fatal(e)
	}
	plain := strings.ReplaceAll(code, "-", "")
	for _, typed := range []string{code, plain, "  " + strings.ToLower(plain) + " ", strings.ToLower(code)} {
		if value, ok := Normalize(typed); !ok || value != plain {
			t.Fatalf("Normalize(%q) = %q, %v", typed, value, ok)
		}
	}
	for _, typed := range []string{"", "short", plain[:31], plain + "A", strings.ReplaceAll(plain, plain[:1], "1"), plain + "\x00", strings.Repeat("A", 129)} {
		if _, ok := Normalize(typed); ok {
			t.Fatalf("Normalize(%q) accepted", typed)
		}
	}
}

func TestTicketLoadRejectsUnsafeFiles(t *testing.T) {
	code, e := NewCode()
	if e != nil {
		t.Fatal(e)
	}
	dir := privateTempDir(t)
	if e = Store(dir, code); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, TicketName)
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(dir); e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatalf("world-readable ticket = %v", e)
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("not a code\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(dir); e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatalf("malformed ticket = %v", e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(dir, "elsewhere"), path); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(dir); e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatalf("symlinked ticket = %v", e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(dir); e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatalf("directory ticket = %v", e)
	}
	if _, e = Load(filepath.Join(dir, "missing")); e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatalf("missing directory = %v", e)
	}
}

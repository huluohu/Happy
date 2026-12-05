package filebrowser

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFileNameContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Names []struct {
			Name  string
			Valid bool
			Key   string
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Names {
		t.Run(c.Name, func(t *testing.T) {
			if got := ValidateName(c.Name); (got == nil) != c.Valid {
				t.Fatalf("valid=%v: %v", c.Valid, got)
			}
			if c.Valid && NameKey(c.Name) != c.Key {
				t.Fatalf("fold %q != %q", NameKey(c.Name), c.Key)
			}
		})
	}
	for _, name := range []string{"", ".", "..", "x.", " x", "x\u2003", "x/y", `x\y`, `x:y`, `x<y`, `x>y`, `x"y`, `x|y`, `x?y`, `x*y`, "x\x00y", "x\ny", "x\u2029y", "x\ufffey", "x\U0010ffffy", string([]byte{0xff}), "Lpt1.txt", "cOn.any", "PrN", "aUx", "CoM1", "NuL"} {
		t.Run("reject/"+name, func(t *testing.T) {
			if ValidateName(name) == nil {
				t.Fatalf("accepted %q", name)
			}
		})
	}
	for _, name := range []string{"COM0", "COM10", "LPT10", "console", "file name", "é", "日本語", "😀"} {
		t.Run("accept/"+name, func(t *testing.T) {
			if err := ValidateName(name); err != nil {
				t.Fatal(err)
			}
		})
	}
	// One key includes active, trash and staging names; owner scoping belongs to Store.
	if NameKey("Straße.txt") != NameKey("STRASSE.txt") || NameKey("e\u0301.txt") != "é.txt" {
		t.Fatal("canonical duplicate key diverged")
	}
	if NameKey("I") == NameKey("ı") || NameKey("İ") != "i\u0307" {
		t.Fatal("Turkish folding changed")
	}
}

func TestFileBounds(t *testing.T) {
	for _, c := range []struct {
		name  string
		valid bool
	}{
		{strings.Repeat("é", 120), true}, {strings.Repeat("a", 120), true}, {strings.Repeat("😀", 60), true}, {strings.Repeat("界", 80), true},
		{strings.Repeat("a", 121), false}, {strings.Repeat("界", 81), false}, {strings.Repeat("é", 120) + "a", false}, {"e\u0301", false},
	} {
		if got := ValidateName(c.name); (got == nil) != c.valid {
			t.Errorf("%d bytes valid=%v: %v", len(c.name), c.valid, got)
		}
	}
	for _, c := range []struct {
		raw   string
		valid bool
	}{
		{`{"name":"zero","bytes":0}`, true}, {`{"name":"max","bytes":16777216}`, true}, {`{"name":"over","bytes":16777217}`, false},
		{`{"name":"negative","bytes":-1}`, false}, {`{"name":"unsafe","bytes":9007199254740992}`, false},
	} {
		var r ReserveRequest
		if err := DecodeExact([]byte(c.raw), &r); (err == nil) != c.valid {
			t.Errorf("%s: %v", c.raw, err)
		}
	}
}

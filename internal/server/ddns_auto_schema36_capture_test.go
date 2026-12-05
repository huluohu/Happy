package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoDNSSchema36ActualStateWire(t *testing.T) {
	path, out := os.Getenv("HAPPY_AUTO_PRIVATE_CAPTURE"), os.Getenv("HAPPY_AUTO_PUBLIC_CAPTURE")
	if path == "" || out == "" {
		t.Skip("owned private/public capture directories not supplied")
	}
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	s := New(g, "", "127.0.0.1:16666", nil)
	for _, tc := range []struct {
		name, secret, file string
		owner              bool
	}{
		{"auto-owner", "isolated local enrollment fixture secret", "owner", true},
		{"wire-viewer", "independent newly chosen fixture secret", "viewer", false},
		{"wire-owner", "independent newly chosen fixture secret", "scoped-owner", false},
	} {
		mode := request(s, "GET", "/api/auth/mode", "", nil)
		if mode.Code != 200 || len(mode.Result().Cookies()) != 1 {
			t.Fatal("auth mode")
		}
		login := request(s, "POST", "/api/login", fmt.Sprintf("{%q:%q,%q:%q}", "username", tc.name, "password", tc.secret), mode.Result().Cookies()[0])
		if login.Code != 200 || len(login.Result().Cookies()) != 1 {
			t.Fatal("login", login.Code)
		}
		cookie := login.Result().Cookies()[0]
		w := request(s, "GET", "/api/state", "", cookie)
		if w.Code != 200 {
			t.Fatal("state", w.Code)
		}
		var state map[string]json.RawMessage
		if e = json.Unmarshal(w.Body.Bytes(), &state); e != nil {
			t.Fatal(e)
		}
		if string(state["schema"]) != "36" || len(state["fileBrowser"]) == 0 || len(state["sessionStamp"]) == 0 {
			t.Fatal("missing actual state fields")
		}
		if string(state["canManageMCPGrants"]) != fmt.Sprint(tc.owner) || string(state["canManageAccounts"]) != fmt.Sprint(tc.owner) {
			t.Fatal("owner capability mismatch")
		}
		if strings.Contains(w.Body.String(), "\"mcpGrant\"") != tc.owner || !strings.Contains(w.Body.String(), "\"cloudflareDNS\"") {
			t.Fatal("history ACL")
		}
		for _, secret := range []string{tc.secret, cookie.Value, "$argon2id$", "\"autoDNS\"", "synthetic-token-only"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("private projection")
			}
		}
		if e = os.MkdirAll(out, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(out, tc.file+".json"), w.Body.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
		if request(s, "POST", "/api/logout", "{}", cookie).Code != 200 {
			t.Fatal("logout")
		}
	}
}

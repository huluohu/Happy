//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestManagedFRPOwnerBootstrapStrictOneFrame(t *testing.T) {
	b := managedHelperBoot{Version: 1, Owner: [32]byte{1}, Boot: [32]byte{2}, Installation: [32]byte{3},
		Manifest: [32]byte{4}, Helper: [32]byte{5}, Port: 17441, Token: strings.Repeat("a", 64), Cert: []byte("cert"), Key: []byte("key"), CA: []byte("CA")}
	b.Retire.Service, b.Retire.Request, b.Retire.Version = [32]byte{6}, [32]byte{7}, 1
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := parseManagedHelperBoot(bytes.NewReader(raw))
	if err != nil || ok.Retire.Request != b.Retire.Request || ok.Port != b.Port {
		t.Fatalf("explicit boot rejected: %v", err)
	}
	for _, fixture := range []string{
		string(raw) + " {}",
		strings.Replace(string(raw), "{", "{\"version\":1,", 1),
		strings.Replace(string(raw), "{", "{\"listen_external\":true,", 1),
		strings.Repeat(" ", managedHelperInputLimit+1),
	} {
		if _, err := parseManagedHelperBoot(strings.NewReader(fixture)); err == nil {
			t.Fatal("ambiguous or unapproved bootstrap accepted")
		}
	}
}

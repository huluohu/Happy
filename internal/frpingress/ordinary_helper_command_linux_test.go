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

func TestManagedLaunchFramePinsExplicitStartMode(t *testing.T) {
	b := managedHelperBoot{Version: 1, Owner: [32]byte{1}, Boot: [32]byte{2}, Installation: [32]byte{3},
		Manifest: [32]byte{4}, Helper: [32]byte{5}, Port: 17441, Token: strings.Repeat("a", 64), Cert: []byte("cert"), Key: []byte("key"), CA: []byte("CA")}
	b.Retire.Service, b.Retire.Request, b.Retire.Version = [32]byte{6}, [32]byte{7}, 1
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []managedStartMode{startEnrolled, startResume} {
		var stream bytes.Buffer
		if err := writeManagedLaunch(&stream, mode, raw); err != nil {
			t.Fatal(err)
		}
		got, parsed, err := readManagedLaunch(&stream)
		if err != nil || got != mode || parsed.Retire != b.Retire {
			t.Fatal("reviewed mode missing on inherited pipe")
		}
	}
	for _, bad := range [][]byte{nil, raw, append([]byte{0}, raw...), append([]byte{3}, raw...), {byte(startResume)}} {
		if _, _, err := readManagedLaunch(bytes.NewReader(bad)); err == nil {
			t.Fatal("missing, unknown or old launch accepted")
		}
	}
	var out bytes.Buffer
	if writeManagedLaunch(&out, 0, raw) == nil || out.Len() != 0 {
		t.Fatal("missing start decision wrote boot data")
	}
	scope := ordinaryScope{owner: b.Owner, boot: b.Boot}
	if managedBoundNotice(scope, b, startEnrolled) == managedBoundNotice(scope, b, startResume) {
		t.Fatal("listener notice crossed start modes")
	}
}

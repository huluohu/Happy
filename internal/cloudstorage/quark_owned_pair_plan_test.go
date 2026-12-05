package cloudstorage

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestQuarkOwnedPairPlansOnlyMissingVerifiableFiles(t *testing.T) {
	local := []BaiduPairLocal{
		{Name: "from-home.txt", Bytes: 4, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("home")))},
		{Name: "clash.txt", Bytes: 4, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("ours")))},
		{Name: "untouchable.txt", Protected: true},
		{Name: "same.txt", Bytes: 4, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("same")))},
	}
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{
		{ID: "q-new", Name: "from-peer.txt", Kind: KindBinary, Bytes: 4},
		{ID: "q-conflict", Name: "CLASH.TXT", Kind: KindBinary, Bytes: 4},
		{ID: "q-protected", Name: "untouchable.txt", Kind: KindBinary, Bytes: 4},
		{ID: "q-untrusted", Name: "unverified.txt", Kind: KindBinary, Bytes: 4},
		{ID: "q-equal", Name: "same.txt", Kind: KindBinary, Bytes: 4},
	}}
	digests := map[string][32]byte{
		"q-new": sha256.Sum256([]byte("peer")), "q-conflict": sha256.Sum256([]byte("else")), "q-protected": sha256.Sum256([]byte("hold")), "q-equal": sha256.Sum256([]byte("same")),
	}
	build := func(binding string) (quarkPairPlan, error) {
		return planQuarkOwnedPair("pinned-dir", binding, local, remote, digests, func(string) bool { return true })
	}
	a, e := build("local-lease")
	if e != nil {
		t.Fatal(e)
	}
	steps := []string{}
	for _, s := range a.Steps {
		steps = append(steps, s.Name+":"+s.Direction+":"+s.State)
	}
	if got := strings.Join(steps, " "); got != "clash.txt::conflict from-home.txt:upload:create-only from-peer.txt:import:create-only same.txt::equal untouchable.txt::conflict" {
		t.Fatal(got)
	}
	slices.Reverse(remote.Entries)
	slices.Reverse(local)
	if b, e := build("local-lease"); e != nil || a.proof != b.proof {
		t.Fatal("reordering invalidated a stable review", e)
	}
	if b, e := build("moved-local-lease"); e != nil || a.proof == b.proof {
		t.Fatal("changed local folder kept review identity", e)
	}
	remote.Entries[0].ID = "replacement-id"
	if b, e := build("local-lease"); e != nil || a.proof == b.proof {
		t.Fatal("remote identity replacement preserved review", e)
	}
	remote.Entries = append(remote.Entries, Entry{ID: "rival", Name: "clash.txt", Kind: KindBinary, Bytes: 4})
	if _, e := build("local-lease"); e == nil {
		t.Fatal("ambiguous duplicate roster accepted")
	}
}

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRebuildSchemaRejectsUnknownHistoricalAuth(t *testing.T) {
	for _, schema := range []int{13, 14, 15} {
		raw, _ := json.Marshal(map[string]any{"schema": schema, "services": []any{map[string]any{"httpAuth": map[string]any{"legacyUnknown": "must not ignore"}}}})
		p := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := load(p); err == nil {
			t.Fatalf("schema %d accepted", schema)
		}
		after, _ := os.ReadFile(p)
		if string(after) != string(raw) {
			t.Fatal("rejected state changed")
		}
	}
}
func TestRebuildSchemaChecksSnapshots(t *testing.T) {
	s := diskState{State: State{Schema: 12, Snapshots: []ConfigSnapshot{{Services: []Spec{{Kind: "static", StaticPolicy: &StaticSitePolicy{Version: "rebuild-v1", CacheMode: "no-store"}}}}}}}
	if validateStateFeatureSchema(s) == nil {
		t.Fatal("history policy accepted below floor")
	}
	raiseStateFeatureSchema(&s)
	if s.Schema != 16 || validateStateFeatureSchema(s) != nil {
		t.Fatal("history floor not retained", s.Schema)
	}
	s.Snapshots[0].Services[0].StaticPolicy.Version = "unknown"
	if validateStateFeatureSchema(s) == nil {
		t.Fatal("unknown policy accepted")
	}
}
func TestLegacyStaticKeepsFloor(t *testing.T) {
	s := diskState{State: State{Schema: 2, Services: []Spec{{Kind: "static", Name: "legacy", Listen: "127.0.0.1:8080", Site: "test"}}}}
	raiseStateFeatureSchema(&s)
	if s.Schema != 2 || validateStateFeatureSchema(s) != nil {
		t.Fatal("legacy changed", s.Schema)
	}
}
func TestRebuildSchemaRejectsDuplicatePolicyFields(t *testing.T) {
	for _, raw := range []string{`{"httpAuth":{"version":"rebuild-v1","mode":"basic","mode":"session"}}`, `{"httpAuth":{"version":"rebuild-v1","mode":"basic","password":"secret"}}`, `{"httpAuth":null,"httpAuth":null}`} {
		var s Spec
		if json.Unmarshal([]byte(raw), &s) == nil {
			t.Fatal("unsafe policy accepted")
		}
	}
}

func TestRebuildSchemaRejectsDuplicateSnapshotServices(t *testing.T) {
	raw := []byte(`{"schema":2,"snapshots":[{"version":0,"services":[{"httpAuth":{"version":"rebuild-v1","mode":"basic"}}],"services":[]}]}`)
	var s diskState
	if e := json.Unmarshal(raw, &s); e == nil {
		t.Fatal("snapshot duplicate key erased authenticated history")
	}
}

func TestFTPPromotionNeverReinterpretsUnsupportedHistoricalSchema(t *testing.T) {
	for _, schema := range []int{0, 13, 14, 15, 28, 999} {
		s := diskState{State: State{Schema: schema}, FTP: &ftpDisk{Services: []FTPRecord{}}}
		raiseStateFeatureSchema(&s)
		if s.Schema != schema {
			t.Errorf("unsupported schema %d promoted to %d", schema, s.Schema)
		}
	}
}

package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFrontendRenewalGrantExtensionKeepsApprovalFloor(t *testing.T) {
	old := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	later := old.Add(time.Hour)
	if got, ok := renewalGrantExtension(old, later.UTC().Format(time.RFC3339Nano)); !ok || !got.Equal(later) {
		t.Fatal("valid extension rejected")
	}
	for _, t0 := range []time.Time{old, old.Add(-time.Second)} {
		if _, ok := renewalGrantExtension(old, t0.UTC().Format(time.RFC3339Nano)); ok {
			t.Fatal("extension rewound due date", t0)
		}
	}
	if _, ok := renewalGrantExtension(time.Time{}, later.UTC().Format(time.RFC3339Nano)); ok {
		t.Fatal("legacy non-time-bounded scope cannot gain a new horizon")
	}
}

func TestFrontendGrantExtensionDiskRejectsAliasesAndNull(t *testing.T) {
	base := `{"binding":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","revision":5,"enabled":false`
	for _, v := range []string{`null`, `""`, `"2026-12-09T00:00:00+00:00"`, `"not-a-date"`} {
		var row frontendPairRenewalDisk
		if json.Unmarshal([]byte(base+`,"grantExtension":`+v+"}"), &row) == nil {
			t.Fatal("non-canonical saved extension accepted", v)
		}
	}
	var valid frontendPairRenewalDisk
	if e := json.Unmarshal([]byte(base+`,"grantExtension":"2026-12-09T00:00:00Z"}`), &valid); e != nil || valid.GrantExtension != "2026-12-09T00:00:00Z" {
		t.Fatal("canonical live save not readable", e)
	}
	var old frontendPairRenewalDisk
	if e := json.Unmarshal([]byte(base+"}"), &old); e != nil || old.GrantExtension != "" {
		t.Fatal("legacy row cannot recover", e)
	}
}

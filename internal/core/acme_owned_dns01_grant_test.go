package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

func TestComposeRenewalGrantCannotWidenLegacyPlan(t *testing.T) {
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	expiry := now.Add(time.Hour)
	for _, tc := range []struct {
		version int
		until   *time.Time
		private bool
		want    int
	}{
		{1, nil, false, 1}, {2, nil, false, 2}, {2, nil, true, 2},
		{1, &expiry, true, 0}, {2, &expiry, true, 0}, {3, nil, true, 0},
		{3, &expiry, false, 0}, {3, &expiry, true, ownedDNS01MaxGrantGenerations},
	} {
		p := ownedDNS01RenewalPlan{Version: tc.version, GrantExpires: tc.until}
		if got := p.generationLimit(tc.private); got != tc.want {
			t.Fatalf("plan scope v%d private=%v got %d want %d", tc.version, tc.private, got, tc.want)
		}
	}
	a := &OwnedDNS01Renewal{grantExpires: expiry}
	if !a.orderAllowedAt(expiry.Add(-time.Nanosecond)) || a.orderAllowedAt(expiry) || a.orderAllowedAt(expiry.Add(time.Second)) {
		t.Fatal("order not fenced at the approved absolute deadline")
	}
	expired := &OwnedDNS01Renewal{grantExpires: time.Now().Add(-time.Second)}
	// No filesystem or valid intent is needed to reject an expired grant.
	if err := (ownedDNS01OrderAuthority{expired}).Check(t.Context(), acmeissuer.Intent{}); err != acmeissuer.ErrDenied {
		t.Fatalf("an expired grant reached effect authorization: %v", err)
	}

}

func TestComposeRenewalMissingGenerationFencesNextOrder(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a := &OwnedDNS01Renewal{root: root, maxGenerations: ownedDNS01MaxGrantGenerations}
	if a.journalName() != ownedDNS01RenewalJournal || !a.laterJournalsAbsent(context.Background()) {
		t.Fatal("wrong first window")
	}
	a.past = append(a.past, nil)
	if a.journalName() != ownedDNS01SecondRenewalJournal {
		t.Fatal("legacy second window renamed")
	}
	a.past = append(a.past, nil)
	if a.journalName() != "dns01-renewal-3.jsonl" || !a.laterJournalsAbsent(context.Background()) {
		t.Fatal("wrong third window")
	}
	if err := os.WriteFile(filepath.Join(dir, "dns01-renewal-4.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if a.laterJournalsAbsent(context.Background()) {
		t.Fatal("missing third order may not be recreated when a fourth is present")
	}
}

func TestComposeRenewalDurationIsBoundedAndExplicit(t *testing.T) {
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	for _, days := range []int{-1, 731} {
		if _, ok := composePairGrantExpiry(now, days); ok {
			t.Fatal("invalid renewal duration allowed", days)
		}
	}
	if p, ok := composePairGrantExpiry(now, 0); !ok || p != nil {
		t.Fatal("zero must leave the legacy two-round plan")
	}
	if p, ok := composePairGrantExpiry(now, 30); !ok || p == nil || !p.Equal(now.Add(30*24*time.Hour)) {
		t.Fatal("exact owner-approved expiry not preserved")
	}
}

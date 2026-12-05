package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/acmeissuer"
)

func TestACMERenewalJournalExactAppendAndStaleWriterFence(t *testing.T) {
	path, master, binding := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, binding)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	ctx := t.Context()
	store, e := v.EnableRecoveryStore(binding, "renewal-cas")
	if e != nil {
		t.Fatal(e)
	}
	sel := acmeRenewalJournalBinding{
		Binding: acmeissuer.Binding{Owner: binding.Owner, Session: "enrolled-session", Revision: 2},
		FirstID: "issue-first", RenewalID: "renew-once",
	}
	owner, e := openACMERenewalJournal(ctx, store, sel)
	if e != nil {
		t.Fatal(e)
	}
	stale, e := openACMERenewalJournal(ctx, store, sel)
	if e != nil {
		t.Fatal(e)
	}
	bad := sel
	bad.Binding.Owner = "foreign-owner"
	if _, e = openACMERenewalJournal(ctx, store, bad); e == nil {
		t.Fatal("foreign vault owner got a journal")
	}
	first := acmeissuer.Record{ID: sel.FirstID, Phase: "intent", Binding: sel.Binding, IntentSHA256: strings.Repeat("a", 64)}
	renew := acmeissuer.Record{ID: sel.RenewalID, Phase: "intent", Binding: sel.Binding, IntentSHA256: strings.Repeat("b", 64)}
	fingerprint := strings.Repeat("c", 64)
	if e = owner.Save(ctx, renew); e == nil {
		t.Fatal("orphan renewal intent admitted")
	}
	if e = owner.Save(ctx, first); e != nil {
		t.Fatal(e)
	}
	if e = stale.Save(ctx, first); e == nil {
		t.Fatal("second writer rebased on existing history")
	}
	if _, e = stale.Load(ctx); e == nil {
		t.Fatal("stale writer stayed live")
	}
	first.Phase, first.OrderURL, first.Fingerprint = "issued", "https://owned.test:4443/acme/order/1", fingerprint
	if e = owner.Save(ctx, first); e != nil {
		t.Fatal(e)
	}
	if e = owner.Save(ctx, renew); e != nil {
		t.Fatal(e)
	}
	renew.Phase, renew.OrderURL, renew.Fingerprint = "issued", "https://owned.test:4443/acme/order/2", fingerprint
	if e = owner.Save(ctx, renew); e == nil {
		t.Fatal("terminal renewal record with no persisted chain admitted")
	}
	// Cryptographic result validation belongs to RestoreVerifiedRenewal.
	// The storage adapter is tested here against its ordering and custody.
	renew.RenewalChain = `["c3ludGhldGljLXB1YmxpYy1jZXJ0aWZpY2F0ZQ=="]`
	if e = owner.Save(ctx, renew); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(path, "recovery.json"))
	if e != nil || bytes.Contains(raw, []byte(renew.RenewalChain)) || bytes.Contains(raw, []byte(renew.OrderURL)) {
		t.Fatal("renewal journal was not sealed on disk", e)
	}
	unknown := renew
	unknown.Phase, unknown.Fingerprint, unknown.RenewalChain = "unknown", "", ""
	if e = owner.Save(ctx, unknown); e != nil {
		t.Fatal("post-commit authority loss was not recorded", e)
	}
	reader, e := openACMERenewalJournal(ctx, store, sel)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := reader.Load(ctx)
	if e != nil || len(rows) != 5 || rows[4] != unknown {
		t.Fatal("terminal unknown not visible to read-only handle", e)
	}
	if e = reader.Save(ctx, renew); e == nil {
		t.Fatal("existing journal gained another writer")
	}
}

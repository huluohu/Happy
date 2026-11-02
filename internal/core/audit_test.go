package core

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendAuditAction(t *testing.T, g *Gateway, name string) {
	t.Helper()
	s := Spec{Name: name, Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880", Enabled: false}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, NewID()); e != nil {
		t.Fatal(e)
	}
}
func TestAuditStablePagesAndObjectPermissions(t *testing.T) {
	g := openTest(t)
	for _, name := range []string{"alpha", "beta", "alpha"} {
		appendAuditAction(t, g, name)
	}
	first, e := g.QueryAudit(owner, AuditQuery{Limit: 2})
	if e != nil {
		t.Fatal(e)
	}
	if len(first.Entries) != 2 || first.NextCursor == "" || first.Entries[0].Service != "alpha" {
		t.Fatal(first)
	}
	appendAuditAction(t, g, "gamma")
	last, e := g.QueryAudit(owner, AuditQuery{Limit: 2, Cursor: first.NextCursor})
	if e != nil || len(last.Entries) != 1 || last.NextCursor != "" || last.Entries[0].ID == first.Entries[0].ID || !last.SnapshotAt.Equal(first.SnapshotAt) {
		t.Fatal(last, e)
	}
	viewer := Principal{Actor: "viewer", Session: "view", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
	allowed, e := g.QueryAudit(viewer, AuditQuery{Limit: 1})
	if e != nil || len(allowed.Entries) != 1 || allowed.Entries[0].Service != "alpha" || allowed.NextCursor == "" {
		t.Fatal(allowed, e)
	}
	if _, e = g.QueryAudit(viewer, AuditQuery{Service: "beta"}); e == nil {
		t.Fatal("unauthorized object filter accepted")
	}
	viewer.ServiceNames = map[string]bool{"beta": true}
	if _, e = g.QueryAudit(viewer, AuditQuery{Limit: 1, Cursor: allowed.NextCursor}); e == nil {
		t.Fatal("cursor survived permission change")
	}
	if _, e = g.QueryAudit(Principal{}, AuditQuery{}); e == nil {
		t.Fatal("unauthenticated audit read")
	}
}
func TestAuditProjectionAndExportDoNotLeakUntrustedFields(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	secret := "SYNTHETIC_SECRET_7c93"
	g.state.Audit = append(g.state.Audit, Audit{Service: "alpha", JobID: "Cookie: " + secret, Actor: "Authorization: Bearer " + secret + "\n=HYPERLINK(https://bad.invalid)", Action: "X-API-Key: " + secret, Status: "-----BEGIN PRIVATE KEY-----" + secret, Digest: secret, At: time.Now()})
	page, e := g.QueryAudit(owner, AuditQuery{})
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(page)
	export, e := g.ExportAudit(owner, AuditQuery{}, "zh-Hans")
	if e != nil {
		t.Fatal(e)
	}
	for _, text := range []string{string(b), export.Content} {
		for _, bad := range []string{secret, "Authorization:", "Cookie:", "X-API-Key:", "PRIVATE KEY", "HYPERLINK", "bad.invalid"} {
			if strings.Contains(text, bad) {
				t.Fatal("sensitive text leaked", bad, text)
			}
		}
	}
	if !strings.HasSuffix(export.Filename, ".md") || !strings.Contains(export.Content, "|") {
		t.Fatal(export)
	}
}
func TestAuditCursorBindingsExpiryRestartAndLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { g.Close() }()
	appendAuditAction(t, g, "alpha")
	appendAuditAction(t, g, "beta")
	page, e := g.QueryAudit(owner, AuditQuery{Limit: 1})
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []AuditQuery{{Limit: 2, Cursor: page.NextCursor}, {Limit: 1, Cursor: page.NextCursor + "x"}, {Limit: 1, Cursor: page.NextCursor, Service: "alpha"}, {Limit: 101}, {Limit: -1}, {From: "not-date"}, {Service: "../private"}, {Action: "Authorization: secret"}, {Status: "=formula"}, {From: "2026-10-30T00:00:00Z", Until: "2026-10-29T00:00:00Z"}} {
		if _, e = g.QueryAudit(owner, q); e == nil {
			t.Fatal("invalid query/cursor accepted", q)
		}
	}
	peer := owner
	peer.Session = "another-login"
	if _, e = g.QueryAudit(peer, AuditQuery{Limit: 1, Cursor: page.NextCursor}); e == nil {
		t.Fatal("cursor changed session")
	}
	before := g.now
	g.now = func() time.Time { return before().Add(11 * time.Minute) }
	if _, e = g.QueryAudit(owner, AuditQuery{Limit: 1, Cursor: page.NextCursor}); e == nil {
		t.Fatal("expired cursor accepted")
	}
	g.now = before
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.QueryAudit(owner, AuditQuery{Limit: 1, Cursor: page.NextCursor}); e == nil {
		t.Fatal("cursor survived process restart")
	}
	g.state.Audit = make([]Audit, 20001)
	if _, e = g.QueryAudit(owner, AuditQuery{}); e == nil {
		t.Fatal("unbounded audit scan")
	}
}
func TestAuditLegacyScopeAndSnapshotDoNotBypassObjectPermissions(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	appendAuditAction(t, g, "beta")
	for i := range g.state.Audit {
		g.state.Audit[i].Service = ""
	}
	for i := range g.state.Jobs {
		g.state.Jobs[i].Service = ""
	}
	g.state.Audit = append(g.state.Audit, Audit{Action: "recovery", Status: "unknown", Digest: "unattributable", At: time.Now()})
	viewer := Principal{Actor: "view", Session: "scoped", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
	page, e := g.QueryAudit(viewer, AuditQuery{})
	if e != nil || len(page.Entries) != 1 || page.Entries[0].Service != "alpha" {
		t.Fatal(page, e)
	}
	state, e := g.Snapshot(viewer)
	if e != nil || len(state.Services) != 1 || state.Services[0].Name != "alpha" || len(state.Jobs) != 1 || len(state.Audit) != 1 {
		t.Fatal("state route bypass", state, e)
	}
	all, e := g.QueryAudit(owner, AuditQuery{})
	if e != nil || len(all.Entries) != 3 {
		t.Fatal(all, e)
	}
}

func TestAuditHistoricalAttributionRejectsMalformedAndContradictoryNames(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	secret := "SYNTHETIC_SNAPSHOT_SECRET_29"
	bad := Spec{Name: "Authorization: " + secret + " ![image](https://bad.invalid)", Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880"}
	g.state.Snapshots = append(g.state.Snapshots, ConfigSnapshot{Services: []Spec{bad}})
	g.state.Audit = append(g.state.Audit, Audit{Digest: digest(bad), Action: "recovery", Status: "unknown", At: time.Now()})
	page, e := g.QueryAudit(owner, AuditQuery{})
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(page)
	artifact, e := g.ExportAudit(owner, AuditQuery{}, "en")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(data), secret) || strings.Contains(artifact.Content, secret) || page.Entries[0].Service != "" {
		t.Fatal("malformed historical identity exported", string(data), artifact.Content)
	}
	first := g.state.Audit[0]
	first.Service = "beta"
	g.state.Audit = append(g.state.Audit, first)
	viewer := Principal{Actor: "viewer", Session: "scope", Role: "viewer", ServiceNames: map[string]bool{"beta": true}}
	page, e = g.QueryAudit(viewer, AuditQuery{})
	if e != nil || len(page.Entries) != 0 {
		t.Fatal("contradictory attribution disclosed", page, e)
	}
}

func TestAuditConcurrentQueriesHaveABoundedQueue(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	g.mu.Lock()
	results := make(chan error, 100)
	for i := 0; i < 100; i++ {
		go func() { _, e := g.QueryAudit(owner, AuditQuery{}); results <- e }()
	}
	rejected := 0
	deadline := time.NewTimer(time.Second)
	waiting := true
	for waiting && rejected < 96 {
		select {
		case e := <-results:
			if e == nil || e.Error() != "audit_busy" {
				g.mu.Unlock()
				t.Fatal("unexpected saturated result", e)
			}
			rejected++
		case <-deadline.C:
			waiting = false
		}
	}
	deadline.Stop()
	g.mu.Unlock()
	for i := rejected; i < 100; i++ {
		<-results
	}
	if rejected < 96 {
		t.Fatal("unbounded query queue", rejected)
	}
}
func TestAuditFiltersAndNoHiddenObjectMetadata(t *testing.T) {
	g := openTest(t)
	base := time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return base }
	appendAuditAction(t, g, "alpha")
	base = base.Add(time.Hour)
	appendAuditAction(t, g, "beta")
	base = base.Add(time.Hour)
	appendAuditAction(t, g, "alpha")
	page, e := g.QueryAudit(owner, AuditQuery{Service: "alpha", Action: "tcp.configure", Status: "succeeded", From: "2026-10-29T00:00:00Z", Until: "2026-10-29T02:00:00Z"})
	if e != nil || len(page.Entries) != 1 || page.Entries[0].Service != "alpha" {
		t.Fatal(page, e)
	}
	viewer := Principal{Actor: "view", Session: "scope", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
	page, e = g.QueryAudit(viewer, AuditQuery{Limit: 1})
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(page)
	if strings.Contains(string(data), "beta") || strings.Contains(string(data), "upper") || strings.Contains(string(data), "total") {
		t.Fatal("hidden metadata", string(data))
	}
	for _, locale := range []string{"zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"} {
		out, e := g.ExportAudit(viewer, AuditQuery{Limit: 1}, locale)
		if e != nil || !strings.HasPrefix(out.Content, "# ") || len(out.Content) > 64<<10 {
			t.Fatal(locale, out, e)
		}
	}
}

func TestAuditCursorBindsExactSubjectBytes(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	appendAuditAction(t, g, "beta")
	first := owner
	first.Actor = string([]byte{255})
	second := first
	second.Actor = string([]byte{254})
	page, e := g.QueryAudit(first, AuditQuery{Limit: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.QueryAudit(second, AuditQuery{Limit: 1, Cursor: page.NextCursor}); e == nil {
		t.Fatal("cursor bound to JSON replacement rather than exact subject")
	}
}

func TestAuditScopedOwnerCannotUseOldApprovalOrReceiptAfterRevocation(t *testing.T) {
	g := openTest(t)
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"alpha": true}
	s := Spec{Name: "alpha", Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880", Enabled: false}
	p, e := g.Preview(scoped, s)
	if e != nil {
		t.Fatal(e)
	}
	scoped.ServiceNames = map[string]bool{}
	if _, e = g.Execute(scoped, p.ID, "revoked-object"); e == nil {
		t.Fatal("revoked object scope used approval")
	}
	if e = g.Cancel(scoped, p.ID); e == nil {
		t.Fatal("revoked object scope used cancel")
	}
	scoped.ServiceNames = map[string]bool{"alpha": true}
	if _, e = g.Execute(scoped, p.ID, "allowed-object"); e != nil {
		t.Fatal(e)
	}
	scoped.ServiceNames = map[string]bool{}
	if _, e = g.Execute(scoped, p.ID, "allowed-object"); e == nil {
		t.Fatal("receipt read bypassed object revocation")
	}
}

func TestAuditExportKeepsTheDisplayedFirstPageSnapshot(t *testing.T) {
	g := openTest(t)
	appendAuditAction(t, g, "alpha")
	appendAuditAction(t, g, "beta")
	first, e := g.QueryAudit(owner, AuditQuery{Limit: 1})
	if e != nil {
		t.Fatal(e)
	}
	if first.Cursor == "" {
		t.Fatal("first page has no stable export/return identity")
	}
	appendAuditAction(t, g, "new-record")
	artifact, e := g.ExportAudit(owner, AuditQuery{Limit: 1, Cursor: first.Cursor}, "en")
	if e != nil || !strings.Contains(artifact.Content, "| beta |") || strings.Contains(artifact.Content, "new-record") {
		t.Fatal("export moved to a different snapshot", artifact.Content, e)
	}
}

func TestAuditSnapshotFreezesLegacyAttributionProof(t *testing.T) {
	g := openTest(t)
	unproven := Spec{Name: "alpha", Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880", Enabled: false}
	g.state.Jobs = append(g.state.Jobs, Job{ID: "legacy-failed-job", Actor: "old-owner", Digest: digest(unproven), Status: "failed"})
	g.state.Audit = append(g.state.Audit, Audit{JobID: "legacy-failed-job", Actor: "old-owner", Digest: digest(unproven), Status: "failed", Action: "service.configure", At: time.Now()})
	appendAuditAction(t, g, "beta")
	viewer := Principal{Actor: "viewer", Session: "view", Role: "viewer", ServiceNames: map[string]bool{"alpha": true, "beta": true}}
	first, e := g.QueryAudit(viewer, AuditQuery{Limit: 25})
	if e != nil || len(first.Entries) != 1 {
		t.Fatal(first, e)
	}
	appendAuditAction(t, g, "alpha") // This newly proves the old failed event's digest.
	replay, e := g.QueryAudit(viewer, AuditQuery{Limit: 25, Cursor: first.Cursor})
	if e != nil || len(replay.Entries) != 1 || replay.Entries[0].ID != first.Entries[0].ID {
		t.Fatal("snapshot attribution changed after append", first, replay, e)
	}
	exported, e := g.ExportAudit(viewer, AuditQuery{Limit: 25, Cursor: first.Cursor}, "en")
	if e != nil || strings.Contains(exported.Content, "| alpha |") {
		t.Fatal("export inserted newly attributed legacy row", exported.Content, e)
	}
}

func TestAuditPublicStatePreservesSafeFailureCodesAndRedactsFreeText(t *testing.T) {
	g := openTest(t)
	secret := "SYNTHETIC_PUBLIC_STATE_SECRET"
	g.state.Jobs = []Job{{ID: NewID(), Actor: "Authorization: " + secret, Code: "persistence_uncertain", Status: "unknown"}, {ID: NewID(), Actor: secret, Code: "Cookie: " + secret, Status: "failed"}}
	state, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	if state.Jobs[0].Code != "persistence_uncertain" || state.Jobs[1].Code != "redacted" {
		t.Fatal("safe diagnostic lost or unsafe one retained", state.Jobs)
	}
	data, _ := json.Marshal(state)
	if strings.Contains(string(data), secret) {
		t.Fatal("raw state history bypass", string(data))
	}
}

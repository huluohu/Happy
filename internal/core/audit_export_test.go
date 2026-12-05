package core

import (
	"encoding/csv"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"
)

var exportInstant = time.Date(2026, 11, 10, 12, 0, 0, 123, time.UTC)

func exportPage() AuditPage {
	return AuditPage{SnapshotAt: exportInstant, Entries: []AuditEntry{
		{At: exportInstant.Add(-time.Second), Service: "alpha", Action: "service.configure", Status: "succeeded", Actor: "actor-a", JobID: "job-a"},
		{At: exportInstant.Add(-2 * time.Second), Service: "beta", Action: "recovery", Status: "failed", Actor: "actor-b", JobID: "job-b"},
	}}
}
func csvRecords(t *testing.T, text string) [][]string {
	t.Helper()
	reader := csv.NewReader(strings.NewReader(text))
	reader.FieldsPerRecord = 9
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return records
}
func TestAuditExportMarkdownCompatibility(t *testing.T) {
	headers := map[string][]string{
		"en":       {"Happy audit export", "Time", "Service", "Action", "Status", "Actor", "Job"},
		"zh-Hans":  {"大喜审计导出", "时间", "服务", "动作", "状态", "发起者", "作业"},
		"zh-Hant":  {"大喜稽核匯出", "時間", "服務", "動作", "狀態", "發起者", "作業"},
		"lzh-Hant": {"大喜稽察之錄", "時", "服務", "所行", "況", "發起之人", "作業"},
		"fr":       {"Export d’audit Happy", "Heure", "Service", "Action", "État", "Auteur", "Tâche"},
		"eo":       {"Happy-revizia eksporto", "Tempo", "Servo", "Ago", "Stato", "Aganto", "Tasko"},
	}
	for locale, h := range headers {
		t.Run(locale, func(t *testing.T) {
			page := exportPage()
			page.Entries = page.Entries[:1]
			page.Entries[0].Actor = "a|b\nc"
			got, err := renderAuditExport(page, locale, AuditExportMarkdown)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("# %s\n\n2026-11-10T12:00:00.000000123Z · 1\n\n| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n| 2026-11-10T11:59:59.000000123Z | alpha | service.configure | succeeded | abc | job-a |\n", h[0], h[1], h[2], h[3], h[4], h[5], h[6])
			if got.Content != want || got.Filename != "happy-audit-20261110T120000.md" || got.ContentType != "text/markdown; charset=utf-8" {
				t.Fatalf("%+v", got)
			}
		})
	}
}
func TestAuditExportCSVRecords(t *testing.T) {
	page := exportPage()
	page.SnapshotAt = page.SnapshotAt.In(time.FixedZone("offset", 7200))
	page.Entries[0].At = page.Entries[0].At.In(time.FixedZone("offset", 7200))
	artifact, err := renderAuditExport(page, "fr", AuditExportCSV)
	if err != nil {
		t.Fatal(err)
	}
	records := csvRecords(t, artifact.Content)
	want := [][]string{
		{"row_type", "snapshot_at", "entry_count", "time", "service", "action", "status", "actor", "job"},
		{"snapshot", "2026-11-10T12:00:00.000000123Z", "2", "", "", "", "", "", ""},
		{"entry", "", "", "2026-11-10T11:59:59.000000123Z", "alpha", "service.configure", "succeeded", "actor-a", "job-a"},
		{"entry", "", "", "2026-11-10T11:59:58.000000123Z", "beta", "recovery", "failed", "actor-b", "job-b"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Fatalf("%q", records)
	}
	if artifact.Filename != "happy-audit-20261110T120000.csv" || artifact.ContentType != "text/csv; charset=utf-8" || strings.HasPrefix(artifact.Content, "\ufeff") || strings.Count(artifact.Content, "\r\n") != 4 || strings.Count(artifact.Content, "\n") != 4 || !strings.HasSuffix(artifact.Content, "\r\n") {
		t.Fatal(artifact)
	}
}
func TestAuditExportCSVEmptyAndLimit(t *testing.T) {
	empty, err := renderAuditExport(AuditPage{SnapshotAt: exportInstant}, "", AuditExportCSV)
	if err != nil {
		t.Fatal(err)
	}
	records := csvRecords(t, empty.Content)
	if len(records) != 2 || len(records[1]) != 9 || records[1][0] != "snapshot" || records[1][2] != "0" {
		t.Fatal(records)
	}
	page := exportPage()
	page.Entries = page.Entries[:1]
	page.Entries[0].Actor = ""
	base, err := renderAuditExport(page, "en", AuditExportCSV)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "汉字", "\""} {
		t.Run(fmt.Sprintf("prefix-%x", prefix), func(t *testing.T) {
			page.Entries[0].Actor = prefix
			initial, err := renderAuditExport(page, "en", AuditExportCSV)
			if err != nil {
				t.Fatal(err)
			}
			page.Entries[0].Actor = prefix + strings.Repeat("x", 65536-len(initial.Content))
			exact, err := renderAuditExport(page, "en", AuditExportCSV)
			if err != nil || len(exact.Content) != 65536 {
				t.Fatal(len(exact.Content), err, len(base.Content))
			}
			page.Entries[0].Actor += "x"
			over, err := renderAuditExport(page, "en", AuditExportCSV)
			if err == nil || err.Error() != "audit_export_limit" || over != (AuditExport{}) {
				t.Fatal(over, err)
			}
		})
	}
}
func TestAuditExportCSVCellSafety(t *testing.T) {
	if got := auditCSVCell(" \t=1+1"); got != "'  =1+1" {
		t.Fatal(got)
	}
	if got := auditCSVCell("a,\"b\""); got != "a,\"b\"" {
		t.Fatal(got)
	}
	for _, marker := range []string{"=", "+", "-", "@"} {
		for _, prefix := range []string{"", " ", "\t", "\r", "\n", "\x7f", "\u0085", "\ufeff", "\u202e", "\u2003\t\ufeff"} {
			got := auditCSVCell(prefix + marker + "1")
			if !strings.HasPrefix(got, "'") {
				t.Fatalf("unsafe %q => %q", prefix+marker, got)
			}
			for _, r := range got {
				if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
					t.Fatalf("control %q", got)
				}
			}
		}
	}
	page := exportPage()
	page.Entries = page.Entries[:1]
	page.Entries[0].Actor = "a,\"汉字\"\r\n\u202e"
	artifact, err := renderAuditExport(page, "en", AuditExportCSV)
	if err != nil {
		t.Fatal(err)
	}
	records := csvRecords(t, artifact.Content)
	if records[2][7] != "a,\"汉字\"   " || strings.Count(artifact.Content, "\n") != 3 {
		t.Fatal(records, artifact.Content)
	}
}
func TestAuditExportOptions(t *testing.T) {
	for _, format := range []AuditExportFormat{"", AuditExportMarkdown, AuditExportCSV} {
		locale, normalized, err := normalizeAuditExport("", format)
		if err != nil || locale != "en" || (normalized != AuditExportMarkdown && normalized != AuditExportCSV) {
			t.Fatal(locale, normalized, err)
		}
		if _, err := renderAuditExport(exportPage(), "invalid", format); err == nil {
			t.Fatal("locale accepted")
		}
	}
	for _, format := range []AuditExportFormat{"CSV", " csv", "json", "csv\n"} {
		if _, _, err := normalizeAuditExport("en", format); err == nil {
			t.Fatal("format accepted", format)
		}
		if artifact, err := renderAuditExport(exportPage(), "en", format); err == nil || artifact != (AuditExport{}) {
			t.Fatal(artifact, err)
		}
	}
}

// RAM-only fixture: no production constructor, writer, path, custody or Close.
func newAuditExportMemoryGateway(t *testing.T) *Gateway {
	t.Helper()
	return &Gateway{state: diskState{State: State{Version: 1}}, now: func() time.Time { return exportInstant }, auditKey: [32]byte{1, 2, 3}, auditBudget: make(chan struct{}, 4), exportBudget: make(chan struct{}, 2), sessionAuthorities: map[string]*principalAuthority{}}
}

// Channels admit before g.mu, allowing bounded deterministic synchronization
// without sleeps, disk fixtures, or production test hooks.
func waitExportSlots(t *testing.T, g *Gateway, count int) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for len(g.exportBudget) != count {
		select {
		case <-deadline:
			t.Fatal("export slots did not fill")
		default:
			runtime.Gosched()
		}
	}
}

func TestAuditExportMemoryProjectionAndSnapshot(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	secret := "SYNTHETIC_RAW_SECRET"
	g.state.Audit = []Audit{
		{Service: "alpha", Actor: "owner", JobID: "old", Action: "service.configure", Status: "succeeded", At: exportInstant.Add(-3 * time.Second)},
		{Service: "beta", Actor: secret, JobID: secret, Action: "recovery", Status: "failed", At: exportInstant.Add(-2 * time.Second)},
		{Service: "alpha", Actor: "Authorization: " + secret, JobID: "Cookie: " + secret, Action: "=" + secret, Status: secret, Digest: secret, At: exportInstant.Add(-time.Second)},
	}
	p := Principal{Actor: "viewer", Session: "session-a", Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"alpha": true}}
	page, err := g.QueryAudit(p, AuditQuery{Limit: 25})
	if err != nil || len(page.Entries) != 2 {
		t.Fatal(page, err)
	}
	g.state.Audit = append(g.state.Audit, Audit{Service: "alpha", Action: "recovery", Status: "succeeded", At: exportInstant})
	query := AuditQuery{Limit: 25, Cursor: page.Cursor}
	artifact, err := g.ExportAuditAs(p, query, "fr", AuditExportCSV)
	if err != nil {
		t.Fatal(err)
	}
	records := csvRecords(t, artifact.Content)
	if len(records) != 4 || records[1][2] != "2" || strings.Contains(artifact.Content, secret) || strings.Contains(artifact.Content, "beta") {
		t.Fatal(records)
	}
	for i, entry := range page.Entries {
		want := []string{"entry", "", "", entry.At.UTC().Format(time.RFC3339Nano), entry.Service, entry.Action, entry.Status, entry.Actor, entry.JobID}
		if !reflect.DeepEqual(records[i+2], want) {
			t.Fatal(records[i+2], want)
		}
	}
	legacy, err := g.ExportAudit(p, query, "")
	if err != nil {
		t.Fatal(err)
	}
	markdown, err := g.ExportAuditAs(p, query, "en", AuditExportMarkdown)
	if err != nil || legacy != markdown {
		t.Fatal(legacy, markdown, err)
	}
	defaults, err := g.ExportAuditAs(p, query, "", "")
	if err != nil || defaults != legacy {
		t.Fatal(defaults, err)
	}
}
func TestAuditExportMemoryAuthorityAndBindings(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	g.state.Audit = []Audit{{Service: "alpha", Action: "recovery", Status: "succeeded", At: exportInstant}}
	p := Principal{Actor: "viewer", Session: "session-a", Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"alpha": true}}
	if _, err := g.ExportAuditAs(Principal{}, AuditQuery{}, "en", AuditExportCSV); err == nil {
		t.Fatal("unauthenticated")
	}
	if _, err := g.ExportAuditAs(p, AuditQuery{Service: "beta"}, "en", AuditExportCSV); err == nil || err.Error() != "forbidden" {
		t.Fatal(err)
	}
	page, err := g.QueryAudit(p, AuditQuery{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"session", "scope", "filter"} {
		changed := p
		query := AuditQuery{Limit: 1, Cursor: page.Cursor}
		switch change {
		case "session":
			changed.Session = "session-b"
		case "scope":
			changed.ServiceNames = map[string]bool{"alpha": true, "beta": true}
		case "filter":
			query.Action = "recovery"
		}
		if _, err := g.ExportAuditAs(changed, query, "en", AuditExportCSV); err == nil || err.Error() != "invalid_audit_cursor" {
			t.Fatal(change, err)
		}
	}
	g.now = func() time.Time { return exportInstant.Add(11 * time.Minute) }
	if _, err := g.ExportAuditAs(p, AuditQuery{Limit: 1, Cursor: page.Cursor}, "en", AuditExportCSV); err == nil || err.Error() != "audit_cursor_expired" {
		t.Fatal(err)
	}
	for _, change := range []string{"retire", "book", "under-lock"} {
		t.Run(change, func(t *testing.T) {
			g := newAuditExportMemoryGateway(t)
			book := fixtureIdentity(t)
			g.state.Identity = &book
			enrolled, err := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "live-session")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = g.ExportAuditAs(enrolled, AuditQuery{}, "en", AuditExportCSV); err != nil {
				t.Fatal(err)
			}
			if change == "under-lock" {
				g.mu.Lock()
				done := make(chan error, 1)
				go func() { _, e := g.ExportAuditAs(enrolled, AuditQuery{}, "en", AuditExportCSV); done <- e }()
				waitExportSlots(t, g, 1)
				deadline := time.After(3 * time.Second)
				for len(g.auditBudget) != 1 {
					select {
					case <-deadline:
						t.Fatal("query did not reach the locked read")
					default:
						runtime.Gosched()
					}
				}
				enrolled.authority.retired = true
				g.mu.Unlock()
				select {
				case err = <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("blocked reader")
				}
			} else {
				if change == "retire" {
					enrolled.authority.retired = true
				} else {
					next, e := book.RevokeSessions(enrolled.Actor, enrolled.Actor, book.Version())
					if e != nil {
						t.Fatal(e)
					}
					g.state.Identity = &next
				}
				_, err = g.ExportAuditAs(enrolled, AuditQuery{}, "en", AuditExportCSV)
			}
			if err == nil || err.Error() != "unauthorized" {
				t.Fatal(err)
			}
		})
	}
}
func TestAuditExportMemoryBudgets(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	g.mu.Lock()
	done := make(chan error, 2)
	for _, format := range []AuditExportFormat{AuditExportMarkdown, AuditExportCSV} {
		go func(format AuditExportFormat) {
			_, err := g.ExportAuditAs(owner, AuditQuery{}, "en", format)
			done <- err
		}(format)
	}
	waitExportSlots(t, g, 2)
	if _, err := g.ExportAuditAs(owner, AuditQuery{}, "en", AuditExportCSV); err == nil || err.Error() != "audit_busy" {
		t.Fatal(err)
	}
	g.mu.Unlock()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("export did not finish")
		}
	}
	if len(g.exportBudget) != 0 || len(g.auditBudget) != 0 {
		t.Fatal("leaked budget")
	}
	for i := 0; i < cap(g.auditBudget); i++ {
		g.auditBudget <- struct{}{}
	}
	if _, err := g.ExportAuditAs(owner, AuditQuery{}, "en", AuditExportCSV); err == nil || err.Error() != "audit_busy" {
		t.Fatal(err)
	}
	for len(g.auditBudget) > 0 {
		<-g.auditBudget
	}
	g.state.Audit = make([]Audit, 20001)
	if _, err := g.ExportAuditAs(owner, AuditQuery{}, "en", AuditExportCSV); err == nil || err.Error() != "audit_capacity" {
		t.Fatal(err)
	}
	if len(g.exportBudget) != 0 || len(g.auditBudget) != 0 {
		t.Fatal("leaked budget on failure")
	}
}

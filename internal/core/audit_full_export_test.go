package core

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

type allAuditExporter interface {
	ExportAllAuditAs(context.Context, Principal, AuditFilter, string, AuditExportFormat) (AuditExport, error)
}

func allAudit(t *testing.T, g *Gateway) allAuditExporter {
	t.Helper()
	v, ok := any(g).(allAuditExporter)
	if !ok {
		t.Fatal("full retained audit export missing")
	}
	return v
}
func TestAuditFullExportMatchesPagedProjection(t *testing.T) {
	g := openTest(t)
	at := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 257; i++ {
		g.state.Audit = append(g.state.Audit, Audit{Service: []string{"alpha", "beta"}[i%2], Action: "tcp.configure", Status: "succeeded", JobID: fmt.Sprint(i), Actor: "SECRET_ACTOR", At: at.Add(time.Duration(i) * time.Second)})
	}
	for _, p := range []Principal{owner, {Actor: "viewer", Session: "v", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}, {Actor: "none", Session: "n", Role: "viewer"}} {
		for _, f := range []AuditFilter{{}, {Service: "alpha"}, {Action: "udp.configure"}, {Status: "succeeded", From: at.Add(5 * time.Second).Format(time.RFC3339), Until: at.Add(31 * time.Second).Format(time.RFC3339)}} {
			if f.Service != "" && !auditAccess(p, f.Service) {
				continue
			}
			q := AuditQuery{Limit: 100, Service: f.Service, Action: f.Action, Status: f.Status, From: f.From, Until: f.Until}
			want := []string{}
			for {
				page, e := g.QueryAudit(p, q)
				if e != nil {
					t.Fatal(e)
				}
				for _, v := range page.Entries {
					want = append(want, v.JobID)
				}
				if page.NextCursor == "" {
					break
				}
				q.Cursor = page.NextCursor
			}
			out, e := allAudit(t, g).ExportAllAuditAs(context.Background(), p, f, "en", AuditExportCSV)
			if e != nil {
				t.Fatal(e)
			}
			rows, e := csv.NewReader(strings.NewReader(out.Content)).ReadAll()
			if e != nil {
				t.Fatal(e)
			}
			got := []string{}
			for _, r := range rows[2:] {
				got = append(got, r[8])
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("full export differs from authorized page order", len(got), len(want))
			}
			if strings.Contains(out.Content, "SECRET_ACTOR") || !strings.HasPrefix(out.Filename, "happy-audit-all-") {
				t.Fatal("unsafe export")
			}
		}
	}
}
func TestAuditFullExportCapacityCancellationAndBudget(t *testing.T) {
	g := openTest(t)
	export := allAudit(t, g)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, e := export.ExportAllAuditAs(ctx, owner, AuditFilter{}, "", "")
	if e != context.Canceled || out.Content != "" {
		t.Fatal(out, e)
	}
	for i := 0; i < 20000; i++ {
		g.state.Audit = append(g.state.Audit, Audit{Service: "alpha", Action: "tcp.configure", Status: "succeeded", At: time.Unix(0, 0)})
	}
	out, e = export.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "", AuditExportCSV)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(strings.NewReader(out.Content)).ReadAll()
	if e != nil || len(rows) != 20002 {
		t.Fatal(len(rows), e)
	}
	g.state.Audit = append(g.state.Audit, Audit{})
	out, e = export.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "", "")
	code(t, e, "audit_capacity")
	if out.Content != "" || len(g.auditBudget) != 0 || len(g.exportBudget) != 0 {
		t.Fatal("partial result or leaked budget")
	}
	g.state.Audit = nil
	g.exportBudget <- struct{}{}
	g.exportBudget <- struct{}{}
	_, e = export.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "", "")
	code(t, e, "audit_busy")
	<-g.exportBudget
	<-g.exportBudget
	if _, e = export.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "", ""); e != nil {
		t.Fatal(e)
	}
}

func TestAuditFullExportBoundedFormatsAndLegacyBytes(t *testing.T) {
	page := AuditPage{SnapshotAt: time.Date(2026, 11, 16, 1, 2, 3, 0, time.UTC), Entries: []AuditEntry{{At: time.Unix(0, 0).UTC(), Service: "\u2003\u200b=\"x,y\"", Action: "+SUM(1)", Status: "@x\n", Actor: "-a", JobID: "正常"}}}
	for locale := range auditExportLabels {
		for _, format := range []AuditExportFormat{AuditExportCSV, AuditExportMarkdown} {
			old, e := renderAuditExport(page, locale, format)
			if e != nil {
				t.Fatal(e)
			}
			full, e := renderAllAuditExport(context.Background(), page, locale, format, len(old.Content))
			if e != nil || full.Content != old.Content {
				t.Fatal("legacy byte mismatch", locale, format, e)
			}
			failOut, e := renderAllAuditExport(context.Background(), page, locale, format, len(old.Content)-1)
			code(t, e, "audit_export_limit")
			if failOut.Content != "" {
				t.Fatal("partial output")
			}
		}
	}
	// Exact 8 MiB including CSV quotes, CRLF and UTF-8, not input rune count.
	base := AuditPage{SnapshotAt: page.SnapshotAt, Entries: []AuditEntry{{At: page.SnapshotAt, Service: "中\""}}}
	small, e := renderAllAuditExport(context.Background(), base, "en", AuditExportCSV, auditFullExportBytes)
	if e != nil {
		t.Fatal(e)
	}
	base.Entries[0].Service += strings.Repeat("x", auditFullExportBytes-len(small.Content))
	out, e := renderAllAuditExport(context.Background(), base, "en", AuditExportCSV, auditFullExportBytes)
	if e != nil || len(out.Content) != auditFullExportBytes {
		t.Fatal(len(out.Content), e)
	}
	base.Entries[0].Service += "x"
	out, e = renderAllAuditExport(context.Background(), base, "en", AuditExportCSV, auditFullExportBytes)
	code(t, e, "audit_export_limit")
	if out.Content != "" {
		t.Fatal("over-limit artifact")
	}
}

type exportStageContext struct {
	context.Context
	g    *Gateway
	once bool
	fn   func()
}

func (c *exportStageContext) Err() error {
	if !c.once && len(c.g.exportBudget) == 1 && len(c.g.auditBudget) == 0 {
		c.once = true
		c.fn()
	}
	return c.Context.Err()
}
func TestAuditFullExportSnapshotAndFinalAuthorityBoundary(t *testing.T) {
	for _, mode := range []string{"append", "cancel", "retire"} {
		t.Run(mode, func(t *testing.T) {
			g := newAuditExportMemoryGateway(t)
			g.state.Audit = []Audit{{Service: "alpha", Action: "tcp.configure", Status: "succeeded", At: time.Unix(0, 0)}}
			p := owner
			if mode == "retire" {
				book := fixtureIdentity(t)
				g.state.Identity = &book
				var e error
				p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "export-session")
				if e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := &exportStageContext{Context: ctx, g: g}
			c.fn = func() {
				switch mode {
				case "append":
					g.mu.Lock()
					g.state.Audit = append(g.state.Audit, Audit{Service: "beta", At: time.Unix(1, 0)})
					g.mu.Unlock()
				case "cancel":
					cancel()
				case "retire":
					g.RevokeAccountSession(p)
				}
			}
			out, e := g.ExportAllAuditAs(c, p, AuditFilter{}, "en", AuditExportCSV)
			if !c.once {
				t.Fatal("render boundary not exercised")
			}
			if mode == "append" {
				rows, err := csv.NewReader(strings.NewReader(out.Content)).ReadAll()
				if e != nil || err != nil || len(rows) != 3 || rows[2][4] != "alpha" {
					t.Fatal("append entered fixed snapshot", e, err)
				}
			} else if e == nil || out.Content != "" {
				t.Fatal("revoked/cancelled artifact", e)
			}
			if len(g.exportBudget) != 0 || len(g.auditBudget) != 0 {
				t.Fatal("leaked slots")
			}
		})
	}
}
func TestAuditFullExportOwnAccountAndConflicts(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	p := Principal{Actor: "viewer", Session: "view", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
	g.state.Jobs = []Job{{ID: "own", Actor: p.Actor, Operation: "identity.profile", Digest: "proof"}, {ID: "conflict", Service: "beta"}}
	g.state.Audit = []Audit{{Actor: p.Actor, JobID: "own", Digest: "proof", Action: "identity.profile", Status: "succeeded"}, {Actor: "someone-else", JobID: "own", Digest: "proof", Action: "identity.profile"}, {Actor: p.Actor, JobID: "own", Digest: "forged", Action: "identity.profile"}, {Service: "alpha", JobID: "conflict", Action: "tcp.configure"}, {Service: "alpha", JobID: "visible", Action: "tcp.configure"}}
	out, e := g.ExportAllAuditAs(context.Background(), p, AuditFilter{}, "en", AuditExportCSV)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(strings.NewReader(out.Content)).ReadAll()
	if e != nil || len(rows) != 4 {
		t.Fatal("own-account/ambiguous scope projection", rows, e)
	}
	_, e = g.ExportAllAuditAs(context.Background(), p, AuditFilter{Service: "beta"}, "en", AuditExportCSV)
	code(t, e, "forbidden")
}
func TestAuditFullExportMaximumCountIndexCost(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	g.state.Version = 256
	for n := 0; n < 128; n++ {
		g.state.Services = append(g.state.Services, Spec{Name: fmt.Sprintf("svc-%03d", n), Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880", TCPMaxConnections: 64, TCPIdleSeconds: 60})
	}
	for n := 0; n < 256; n++ {
		g.state.Snapshots = append(g.state.Snapshots, ConfigSnapshot{Version: uint64(n), Services: g.state.Services})
	}
	for n := 0; n < 20000; n++ {
		g.state.Audit = append(g.state.Audit, Audit{Service: "svc-000", JobID: fmt.Sprint(n), Action: "tcp.configure", Status: "succeeded", At: time.Unix(int64(n), 0)})
	}
	start := time.Now()
	page, e := g.allAuditSnapshot(context.Background(), owner, AuditQuery{}, time.Time{}, time.Time{})
	elapsed := time.Since(start)
	if e != nil || len(page.Entries) != 20000 {
		t.Fatal(e, len(page.Entries))
	}
	t.Logf("synthetic maximum-count fixture: 256 histories x128 plain TCP Specs +128 current,20000 audit; one locked index/projection elapsed=%s; not maximum payload/RSS qualification", elapsed)
}

type auditCountingCancelContext struct {
	context.Context
	calls int
	after int
}

func (c *auditCountingCancelContext) Err() error {
	c.calls++
	if c.calls >= c.after {
		return context.Canceled
	}
	return nil
}
func TestAuditFullExportCancelsWithinHistoryIndex(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	specs := make([]Spec, 128)
	for i := range specs {
		specs[i] = Spec{Name: fmt.Sprintf("svc-%d", i)}
	}
	g.state.Snapshots = []ConfigSnapshot{{Version: 0, Services: specs}}
	ctx := &auditCountingCancelContext{Context: context.Background(), after: 50}
	out, e := g.ExportAllAuditAs(ctx, owner, AuditFilter{}, "en", AuditExportCSV)
	if e != context.Canceled || out.Content != "" || ctx.calls != 50 || len(g.auditBudget) != 0 || len(g.exportBudget) != 0 {
		t.Fatal(e, ctx.calls, "history index ignored cancellation or leaked budget")
	}
	if _, e = g.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "en", AuditExportCSV); e != nil {
		t.Fatal(e)
	}
}
func TestAuditFullExportTwoReadersThirdBusyAndCancellation(t *testing.T) {
	g := newAuditExportMemoryGateway(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 2)
	func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		for i := 0; i < 2; i++ {
			go func() { _, e := g.ExportAllAuditAs(ctx, owner, AuditFilter{}, "en", AuditExportCSV); done <- e }()
		}
		waitExportSlots(t, g, 2)
		_, e := g.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "en", AuditExportCSV)
		code(t, e, "audit_busy")
		cancel()
	}()
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if e != context.Canceled {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("cancelled export did not finish after mutex release")
		}
	}
	if len(g.auditBudget) != 0 || len(g.exportBudget) != 0 {
		t.Fatal("cancelled readers leaked shared budgets")
	}
	if _, e := g.ExportAllAuditAs(context.Background(), owner, AuditFilter{}, "en", AuditExportCSV); e != nil {
		t.Fatal(e)
	}
}

func TestAuditFullExportWriterCannotBypassLimitOrCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		if cancelled {
			cancel()
		}
		b := auditBoundedBuffer{ctx: ctx, max: 16}
		w := bufio.NewWriterSize(&b, 32)
		_, e := w.WriteString(strings.Repeat("x", 8192))
		if e == nil {
			e = w.Flush()
		}
		cancel()
		if e == nil || b.Len() > 16 {
			t.Fatalf("direct StringWriter bypass: cancelled=%v bytes=%d err=%v", cancelled, b.Len(), e)
		}
		if cancelled && e != context.Canceled {
			t.Fatal(e)
		}
	}
}

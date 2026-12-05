package core

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AuditFilter intentionally has no cursor or page limit: export-all creates a
// fresh authorized snapshot of all currently retained matching audit entries.
type AuditFilter struct {
	Service string `json:"service,omitempty"`
	Action  string `json:"action,omitempty"`
	Status  string `json:"status,omitempty"`
	From    string `json:"from,omitempty"`
	Until   string `json:"until,omitempty"`
}

const auditFullExportBytes = 8 << 20

func (g *Gateway) ExportAllAuditAs(ctx context.Context, p Principal, filter AuditFilter, locale string, format AuditExportFormat) (AuditExport, error) {
	if err := ctx.Err(); err != nil {
		return AuditExport{}, err
	}
	if err := authorize(p, false); err != nil {
		return AuditExport{}, err
	}
	if len(p.Actor) > 256 || len(p.Session) > 256 || len(p.ServiceNames) > 128 {
		return AuditExport{}, fail("forbidden")
	}
	q, from, until, err := normalizeAudit(AuditQuery{Service: filter.Service, Action: filter.Action, Status: filter.Status, From: filter.From, Until: filter.Until})
	if err != nil {
		return AuditExport{}, err
	}
	if q.Service != "" && !auditAccess(p, q.Service) {
		return AuditExport{}, fail("forbidden")
	}
	locale, format, err = normalizeAuditExport(locale, format)
	if err != nil {
		return AuditExport{}, err
	}
	select {
	case g.exportBudget <- struct{}{}:
		defer func() { <-g.exportBudget }()
	default:
		return AuditExport{}, fail("audit_busy")
	}
	page, err := g.allAuditSnapshot(ctx, p, q, from, until)
	if err != nil {
		return AuditExport{}, err
	}
	artifact, err := renderAllAuditExport(ctx, page, locale, format, auditFullExportBytes)
	if err != nil {
		return AuditExport{}, err
	}
	if err = g.CheckPrincipal(p); err != nil {
		return AuditExport{}, err
	}
	if err = ctx.Err(); err != nil {
		return AuditExport{}, err
	}
	return artifact, nil
}

// This single lock covers the index and projection, not rendering or network I/O.
// Waiting for sync.Mutex cannot be interrupted; cancellation is checked on entry.
func (g *Gateway) allAuditSnapshot(ctx context.Context, p Principal, q AuditQuery, from, until time.Time) (AuditPage, error) {
	select {
	case g.auditBudget <- struct{}{}:
		defer func() { <-g.auditBudget }()
	default:
		return AuditPage{}, fail("audit_busy")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AuditPage{}, err
	}
	if err := g.authorizeLocked(p, false); err != nil {
		return AuditPage{}, err
	}
	if g.closed {
		return AuditPage{}, fail("closed")
	}
	if len(g.state.Audit) > 20000 {
		return AuditPage{}, fail("audit_capacity")
	}
	page := AuditPage{SnapshotAt: g.now().UTC(), Entries: []AuditEntry{}}
	digests, jobs, err := g.auditIndexesAtContext(ctx, g.state.Version, len(g.state.Jobs))
	if err != nil {
		return AuditPage{}, err
	}
	ownJobs := map[string]string{}
	for _, job := range g.state.Jobs {
		if err := ctx.Err(); err != nil {
			return AuditPage{}, err
		}
		if selfAccountOperation(job.Operation) && job.Actor == p.Actor && job.Service == "" {
			ownJobs[job.ID] = job.Digest + "|" + job.Operation
		}
	}
	privateJobs := webdavPrivateAuditJobs(g.state.Jobs)
	g.addDevicePrivateRevocationsLocked(privateJobs)
	for i := len(g.state.Audit) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return AuditPage{}, err
		}
		a := g.state.Audit[i]
		service := auditService(a, digests, jobs)
		if mcpOperation(a.Action) && !auditFullAccess(p) || !webdavPrivateAuditAllowed(p, a, privateJobs) || (!auditAccess(p, service) && !ownAccountAudit(p, a, ownJobs)) || q.Service != "" && q.Service != service || q.Action != "" && q.Action != a.Action || q.Status != "" && q.Status != a.Status || !from.IsZero() && a.At.Before(from) || !until.IsZero() && !a.At.Before(until) {
			continue
		}
		page.Entries = append(page.Entries, g.projectAudit(a, i, service))
	}
	return page, nil
}

type auditBoundedBuffer struct {
	buffer bytes.Buffer
	ctx    context.Context
	max    int
	err    error
}

func (b *auditBoundedBuffer) Len() int       { return b.buffer.Len() }
func (b *auditBoundedBuffer) String() string { return b.buffer.String() }
func (b *auditBoundedBuffer) Write(p []byte) (int, error) {
	if b.err == nil {
		b.err = b.ctx.Err()
	}
	if b.err == nil && len(p) > b.max-b.Len() {
		b.err = fail("audit_export_limit")
	}
	if b.err != nil {
		return 0, b.err
	}
	return b.buffer.Write(p)
}
func renderAllAuditExport(ctx context.Context, page AuditPage, locale string, format AuditExportFormat, maxBytes int) (AuditExport, error) {
	locale, format, err := normalizeAuditExport(locale, format)
	if err != nil {
		return AuditExport{}, err
	}
	if len(page.Entries) > 20000 {
		return AuditExport{}, fail("audit_capacity")
	}
	hasMCP := auditHasMCP(page)
	b := auditBoundedBuffer{ctx: ctx, max: maxBytes}
	extension, contentType := ".md", "text/markdown; charset=utf-8"
	if format == AuditExportCSV {
		extension, contentType = ".csv", "text/csv; charset=utf-8"
		w := csv.NewWriter(&b)
		w.UseCRLF = true
		if err = w.Write(auditExtraCell([]string{"row_type", "snapshot_at", "entry_count", "time", "service", "action", "status", "actor", "job"}, "mcp_grant", hasMCP)); err != nil {
			return AuditExport{}, err
		}
		if err = w.Write(auditExtraCell([]string{"snapshot", page.SnapshotAt.UTC().Format(time.RFC3339Nano), strconv.Itoa(len(page.Entries)), "", "", "", "", "", ""}, "", hasMCP)); err != nil {
			return AuditExport{}, err
		}
		for _, entry := range page.Entries {
			if err = ctx.Err(); err != nil {
				return AuditExport{}, err
			}
			if err = w.Write(auditExtraCell([]string{"entry", "", "", entry.At.UTC().Format(time.RFC3339Nano), auditCSVCell(entry.Service), auditCSVCell(entry.Action), auditCSVCell(entry.Status), auditCSVCell(entry.Actor), auditCSVCell(entry.JobID)}, auditMCPCell(entry.MCPGrant), hasMCP)); err != nil {
				return AuditExport{}, err
			}
		}
		w.Flush()
		if err = w.Error(); err != nil {
			return AuditExport{}, err
		}
	} else {
		h := auditExportLabels[locale]
		fmt.Fprintf(&b, "# %s\n\n%s · %d\n\n| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n", h[0], page.SnapshotAt.Format(time.RFC3339Nano), len(page.Entries), h[1], h[2], h[3], h[4], h[5], h[6])
		for _, entry := range page.Entries {
			if err = ctx.Err(); err != nil {
				return AuditExport{}, err
			}
			values := []string{entry.At.Format(time.RFC3339Nano), entry.Service, entry.Action, entry.Status, entry.Actor, entry.JobID}
			for i, v := range values {
				values[i] = strings.ReplaceAll(strings.ReplaceAll(v, "|", ""), "\n", "")
			}
			fmt.Fprintf(&b, "| %s |\n", strings.Join(values, " | "))
			if entry.MCPGrant != nil {
				fmt.Fprintf(&b, "\nMCP %s: %s\n\n", entry.ID, auditMCPCell(entry.MCPGrant))
			}
			if b.err != nil {
				return AuditExport{}, b.err
			}
		}
	}
	if b.err != nil {
		return AuditExport{}, b.err
	}
	if err = ctx.Err(); err != nil {
		return AuditExport{}, err
	}
	return AuditExport{Filename: "happy-audit-all-" + page.SnapshotAt.UTC().Format("20060102T150405") + extension, ContentType: contentType, Content: b.String()}, nil
}

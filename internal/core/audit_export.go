package core

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type AuditExportFormat string

const (
	AuditExportMarkdown AuditExportFormat = "markdown"
	AuditExportCSV      AuditExportFormat = "csv"
)

var auditExportLabels = map[string][]string{"en": {"Happy audit export", "Time", "Service", "Action", "Status", "Actor", "Job"}, "zh-Hans": {"大喜审计导出", "时间", "服务", "动作", "状态", "发起者", "作业"}, "zh-Hant": {"大喜稽核匯出", "時間", "服務", "動作", "狀態", "發起者", "作業"}, "lzh-Hant": {"大喜稽察之錄", "時", "服務", "所行", "況", "發起之人", "作業"}, "fr": {"Export d’audit Happy", "Heure", "Service", "Action", "État", "Auteur", "Tâche"}, "eo": {"Happy-revizia eksporto", "Tempo", "Servo", "Ago", "Stato", "Aganto", "Tasko"}}

func normalizeAuditExport(locale string, format AuditExportFormat) (string, AuditExportFormat, error) {
	if locale == "" {
		locale = "en"
	}
	if format == "" {
		format = AuditExportMarkdown
	}
	if _, ok := auditExportLabels[locale]; !ok || (format != AuditExportMarkdown && format != AuditExportCSV) {
		return "", "", fail("invalid_audit_query")
	}
	return locale, format, nil
}

// auditCSVCell keeps data on one physical line and defuses spreadsheet formulas,
// including markers hidden behind Unicode whitespace or formatting controls.
func auditCSVCell(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value)
	for _, r := range value {
		if unicode.IsSpace(r) {
			continue
		}
		if r == '=' || r == '+' || r == '-' || r == '@' {
			return "'" + value
		}
		break
	}
	return value
}

func auditHasMCP(page AuditPage) bool {
	for _, e := range page.Entries {
		if e.MCPGrant != nil {
			return true
		}
	}
	return false
}
func auditMCPCell(m *MCPGrantAudit) string {
	if m == nil {
		return ""
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}
func auditExtraCell(row []string, extra string, include bool) []string {
	if include {
		return append(row, extra)
	}
	return row
}

// Pure rendering accepts only the already-authorized QueryAudit projection.
func renderAuditExport(page AuditPage, locale string, format AuditExportFormat) (AuditExport, error) {
	locale, format, e := normalizeAuditExport(locale, format)
	if e != nil {
		return AuditExport{}, e
	}
	var b bytes.Buffer
	extension, contentType := ".md", "text/markdown; charset=utf-8"
	if format == AuditExportCSV {
		extension, contentType = ".csv", "text/csv; charset=utf-8"
		writer := csv.NewWriter(&b)
		writer.UseCRLF = true
		rows := [][]string{
			{"row_type", "snapshot_at", "entry_count", "time", "service", "action", "status", "actor", "job"},
			{"snapshot", page.SnapshotAt.UTC().Format(time.RFC3339Nano), strconv.Itoa(len(page.Entries)), "", "", "", "", "", ""},
		}
		for _, entry := range page.Entries {
			rows = append(rows, []string{"entry", "", "", entry.At.UTC().Format(time.RFC3339Nano), auditCSVCell(entry.Service), auditCSVCell(entry.Action), auditCSVCell(entry.Status), auditCSVCell(entry.Actor), auditCSVCell(entry.JobID)})
		}
		if auditHasMCP(page) {
			rows[0] = append(rows[0], "mcp_grant")
			rows[1] = append(rows[1], "")
			for i, e := range page.Entries {
				rows[i+2] = append(rows[i+2], auditMCPCell(e.MCPGrant))
			}
		}
		if e = writer.WriteAll(rows); e != nil {
			return AuditExport{}, e
		}
	} else {
		header := auditExportLabels[locale]
		fmt.Fprintf(&b, "# %s\n\n%s · %d\n\n| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n", header[0], page.SnapshotAt.Format(time.RFC3339Nano), len(page.Entries), header[1], header[2], header[3], header[4], header[5], header[6])
		for _, entry := range page.Entries {
			values := []string{entry.At.Format(time.RFC3339Nano), entry.Service, entry.Action, entry.Status, entry.Actor, entry.JobID}
			for i, v := range values {
				values[i] = strings.ReplaceAll(strings.ReplaceAll(v, "|", ""), "\n", "")
			}
			fmt.Fprintf(&b, "| %s |\n", strings.Join(values, " | "))
		}
	}
	if format == AuditExportMarkdown && auditHasMCP(page) {
		fmt.Fprintln(&b, "\nMCP grant metadata:")
		for _, e := range page.Entries {
			if e.MCPGrant != nil {
				fmt.Fprintf(&b, "- %s: %s\n", e.ID, auditMCPCell(e.MCPGrant))
			}
		}
	}
	if b.Len() > 64<<10 {
		return AuditExport{}, fail("audit_export_limit")
	}
	stamp := page.SnapshotAt
	if format == AuditExportCSV {
		stamp = stamp.UTC()
	}
	return AuditExport{Filename: "happy-audit-" + stamp.Format("20060102T150405") + extension, ContentType: contentType, Content: b.String()}, nil
}

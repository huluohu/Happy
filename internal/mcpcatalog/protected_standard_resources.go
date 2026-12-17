package mcpcatalog

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
)

// ListReviewedResourceNames makes only a bounded metadata request. Opaque
// resource URIs and page cursors never become navigable links or operations.
func (p *ProtectedCatalog) ListReviewedResourceNames(ctx context.Context) ([]string, bool, error) {
	return p.listReviewedResourceNames(ctx, 1, nil)
}

// ListReviewedResourcePages follows only bounded cursors issued by the same
// provider in this explicitly approved session. It never interprets URIs.
func (p *ProtectedCatalog) ListReviewedResourcePages(ctx context.Context, stillApproved func() bool) ([]string, bool, error) {
	if stillApproved == nil {
		return nil, false, ErrProtectedConfiguration
	}
	return p.listReviewedResourceNames(ctx, 4, stillApproved)
}

func (p *ProtectedCatalog) listReviewedResourceNames(ctx context.Context, pageLimit int, stillApproved func() bool) ([]string, bool, error) {
	if p == nil || p.roots == nil || p.token == "" {
		return nil, false, ErrProtectedConfiguration
	}
	if !isStandardProtectedProtocol(p.protocol) {
		return nil, false, errVersion
	}
	var names []string
	var limited bool
	err := p.withStandardCapability(ctx, "resources", errResources, func(ctx context.Context, m *standardMCPExchange) error {
		if stillApproved != nil && !stillApproved() {
			return ErrProtectedConfiguration
		}
		payload, _, err := m.read(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`), "2", true)
		if err != nil {
			return err
		}
		names = make([]string, 0, maxItems)
		seen := make(map[string]bool, maxItems)
		cursors := make(map[string]bool, pageLimit)
		remaining := maxItems
		for page := 1; ; page++ {
			if stillApproved != nil && !stillApproved() {
				return ErrProtectedConfiguration
			}
			fields, err := exactTemplateObject(payload, map[string]byte{"resources": '[', "nextCursor": '"', "_meta": '{'})
			var rows []json.RawMessage
			var cursor string
			if err != nil || json.Unmarshal(fields["resources"], &rows) != nil || rows == nil ||
				(fields["nextCursor"] != nil && json.Unmarshal(fields["nextCursor"], &cursor) != nil) {
				return errReply
			}
			batch := min(remaining, len(rows))
			remaining -= batch
			limited = limited || batch < len(rows)
			for _, raw := range rows[:batch] {
				row, err := exactTemplateObject(raw, map[string]byte{
					"uri": '"', "name": '"', "title": '"', "description": '"',
					"mimeType": '"', "icons": '[', "annotations": '{', "size": 'n', "_meta": '{',
				})
				var name, uri string
				if err != nil || json.Unmarshal(row["name"], &name) != nil || json.Unmarshal(row["uri"], &uri) != nil ||
					uri == "" || seen[name] || strings.Contains(name, m.token) ||
					(m.session != "" && strings.Contains(name, m.session)) {
					limited = true
					continue
				}
				if _, safe := display(Entry{Name: name}); !safe {
					limited = true
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
			if cursor == "" {
				return nil
			}
			if page == pageLimit || remaining == 0 || cursors[cursor] {
				limited = true
				return nil
			}
			if len(cursor) > 1024 || strings.ContainsFunc(cursor, unicode.IsControl) ||
				strings.Contains(cursor, m.token) || (m.session != "" && strings.Contains(cursor, m.session)) {
				return errReply
			}
			cursors[cursor] = true
			id := page + 2
			request, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": id, "method": "resources/list", "params": map[string]string{"cursor": cursor},
			})
			if err != nil {
				return errReply
			}
			if stillApproved != nil && !stillApproved() {
				return ErrProtectedConfiguration
			}
			payload, _, err = m.read(ctx, request, strconv.Itoa(id), true)
			if err != nil {
				return err
			}
		}
	})
	if err != nil {
		return nil, false, err
	}
	return names, limited, nil
}

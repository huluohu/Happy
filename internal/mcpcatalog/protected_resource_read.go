package mcpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrProtectedResource = errors.New("mcp_protected_resource_not_eligible")

// ErrProtectedResourceChanged means the reviewed identity could not be
// re-established before dispatch; no resources/read was sent.
var ErrProtectedResourceChanged = errors.New("mcp_protected_resource_changed")

// ErrProtectedResourceResult means a read was attempted but no single
// approved text result could be confirmed. The source must not be retried.
var ErrProtectedResourceResult = errors.New("mcp_protected_resource_result_unconfirmed")

func ValidProtectedResourceName(name string) bool {
	_, safe := display(Entry{Name: name})
	return safe
}

func safeResourceIdentifier(raw string) bool {
	if len(raw) == 0 || len(raw) > 512 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "?#\\") ||
		strings.ContainsFunc(raw, func(r rune) bool { return !unicode.IsGraphic(r) || unicode.IsSpace(r) }) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.User != nil || u.String() != raw {
		return false
	}
	// Web links can represent direct web resources under MCP. This viewer
	// intentionally accepts only identifiers to be resolved by the provider.
	return !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")
}

func (m *standardMCPExchange) resourceSecret(s string) bool {
	return strings.Contains(s, m.token) || (m.session != "" && strings.Contains(s, m.session))
}

// PreviewPlainTextResource projects a unique name from a complete, bounded
// list. It does not read resource contents or interpret the URI as a route.
func (p *ProtectedCatalog) PreviewPlainTextResource(ctx context.Context, name string, approved func() bool) (string, error) {
	return p.reviewPlainTextResource(ctx, name, "", approved)
}

// ReadReviewedPlainTextResource uses a fresh session, then reads a single
// resource only if the exact identifier and content type still match review.
func (p *ProtectedCatalog) ReadReviewedPlainTextResource(ctx context.Context, name, uri string, approved func() bool) (string, error) {
	if !safeResourceIdentifier(uri) {
		return "", ErrProtectedResource
	}
	return p.reviewPlainTextResource(ctx, name, uri, approved)
}

func (p *ProtectedCatalog) reviewPlainTextResource(ctx context.Context, name, expected string, approved func() bool) (string, error) {
	if p == nil || p.roots == nil || p.token == "" || !ValidProtectedResourceName(name) ||
		approved == nil || ctx == nil || ctx.Err() != nil || !approved() {
		return "", ErrProtectedConfiguration
	}
	var result string
	err := p.withStandardCapability(ctx, "resources", errResources, func(ctx context.Context, m *standardMCPExchange) error {
		if m.resourceSecret(name) || !approved() {
			return ErrProtectedConfiguration
		}
		payload, _, err := m.read(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`), "2", true)
		if err != nil {
			return err
		}
		if !approved() {
			return ErrProtectedConfiguration
		}
		uri, err := m.selectPlainTextResource(payload, name)
		if err != nil {
			if expected != "" && errors.Is(err, ErrProtectedResource) {
				return ErrProtectedResourceChanged
			}
			return err
		}
		if expected == "" {
			result = uri
			return nil
		}
		if expected != uri {
			return ErrProtectedResourceChanged
		}
		req, err := json.Marshal(struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      int               `json:"id"`
			Method  string            `json:"method"`
			Params  map[string]string `json:"params"`
		}{"2.0", 3, "resources/read", map[string]string{"uri": uri}})
		if err != nil || ctx.Err() != nil || !approved() {
			return ErrProtectedConfiguration
		}
		payload, _, err = m.read(ctx, req, "3", true)
		if err != nil {
			return ErrProtectedResourceResult
		}
		result, err = m.plainTextResourceResult(payload, uri)
		if err != nil {
			return ErrProtectedResourceResult
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil || !approved() {
		return "", ErrProtectedConfiguration
	}
	return result, nil
}

func (m *standardMCPExchange) selectPlainTextResource(payload json.RawMessage, name string) (string, error) {
	fields, err := exactTemplateObject(payload, map[string]byte{"resources": '[', "nextCursor": '"', "_meta": '{'})
	var rows []json.RawMessage
	var cursor string
	if err != nil || json.Unmarshal(fields["resources"], &rows) != nil || rows == nil || len(rows) > maxItems ||
		(fields["nextCursor"] != nil && (json.Unmarshal(fields["nextCursor"], &cursor) != nil || cursor != "")) {
		return "", ErrProtectedResource
	}
	selected := ""
	for _, raw := range rows {
		row, err := exactTemplateObject(raw, map[string]byte{"uri": '"', "name": '"', "title": '"', "description": '"', "mimeType": '"', "icons": '[', "annotations": '{', "size": 'n', "_meta": '{'})
		var candidate, uri, mime string
		if err != nil || json.Unmarshal(row["name"], &candidate) != nil || json.Unmarshal(row["uri"], &uri) != nil {
			return "", ErrProtectedResource
		}
		if candidate != name {
			continue
		}
		if selected != "" || json.Unmarshal(row["mimeType"], &mime) != nil || mime != "text/plain" ||
			!safeResourceIdentifier(uri) || m.resourceSecret(uri) {
			return "", ErrProtectedResource
		}
		selected = uri
	}
	if selected == "" {
		return "", ErrProtectedResource
	}
	return selected, nil
}

func (m *standardMCPExchange) plainTextResourceResult(payload json.RawMessage, expected string) (string, error) {
	fields, err := exactTemplateObject(payload, map[string]byte{"contents": '[', "_meta": '{'})
	var contents []json.RawMessage
	if err != nil || json.Unmarshal(fields["contents"], &contents) != nil || len(contents) != 1 {
		return "", errReply
	}
	row, err := exactTemplateObject(contents[0], map[string]byte{"uri": '"', "mimeType": '"', "text": '"', "_meta": '{'})
	var uri, mime, content string
	if err != nil || json.Unmarshal(row["uri"], &uri) != nil || uri != expected ||
		json.Unmarshal(row["mimeType"], &mime) != nil || mime != "text/plain" ||
		json.Unmarshal(row["text"], &content) != nil || len(content) > 8192 || m.resourceSecret(content) {
		return "", errReply
	}
	return content, nil
}

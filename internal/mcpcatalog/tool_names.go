package mcpcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"
)

const (
	toolNamesRequestID      = 4
	verifiedToolDiscoveryID = 6
	verifiedToolNamesID     = 7
)

// ToolCatalogProtocol identifies the exact stateless revision this client uses.
const ToolCatalogProtocol = version

var errTools = errors.New("mcp_catalog_tools_not_advertised")

var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// We neither interpret nor use the schema. This deliberately excludes any
// definition that mentions the parameter-header extension, including escaped
// key spellings, rather than implementing an unsupported header mapping.
func headerFreeToolSchema(raw json.RawMessage) bool {
	var root struct{ Type string }
	if json.Unmarshal(raw, &root) != nil || root.Type != "object" {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	for {
		token, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil || token == "x-mcp-header" {
			return false
		}
	}
}

// ReadToolNames is a foreground, names-only projection of one page from the
// operator-designated no-auth loopback endpoint. No action surface is returned.
func ReadToolNames(ctx context.Context, port string) ([]string, bool, error) {
	return readToolNames(ctx, port, false)
}

// ReadVerifiedToolNames requires explicit stateless discovery and a tools
// capability before issuing any list request. It never invokes tools.
func ReadVerifiedToolNames(ctx context.Context, port string) ([]string, bool, error) {
	return readToolNames(ctx, port, true)
}

func readToolNames(ctx context.Context, port string, verified bool) ([]string, bool, error) {
	call, close, err := openCatalog(port)
	if err != nil {
		return nil, false, err
	}
	defer close()
	return listToolNames(ctx, call, verified)
}

func listToolNames(ctx context.Context, call catalogRequest, verified bool) ([]string, bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, false, errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	requestID := toolNamesRequestID
	if verified {
		if err := requireModernTools(ctx, call); err != nil {
			return nil, false, err
		}
		requestID = verifiedToolNamesID
	}
	var list struct {
		ResultType string `json:"resultType"`
		NextCursor string `json:"nextCursor"`
		Tools      []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := call(ctx, requestID, "", &list); err != nil {
		return nil, false, err
	}
	if ctx.Err() != nil || list.ResultType != "complete" || list.Tools == nil {
		return nil, false, errReply
	}
	limited := len(list.Tools) > maxItems || list.NextCursor != ""
	seen := make(map[string]bool, maxItems)
	var names []string
	for _, row := range list.Tools[:min(len(list.Tools), maxItems)] {
		if !toolName.MatchString(row.Name) || !headerFreeToolSchema(row.InputSchema) || seen[row.Name] {
			limited = true
			continue
		}
		seen[row.Name] = true
		names = append(names, row.Name)
	}
	if ctx.Err() != nil {
		return nil, false, errReply
	}
	return names, limited, nil
}

func requireModernTools(ctx context.Context, call catalogRequest) error {
	var discovery json.RawMessage
	if err := call(ctx, verifiedToolDiscoveryID, "", &discovery); err != nil {
		return err
	}
	fields, err := exactTemplateObject(discovery, map[string]byte{
		"resultType": '"', "supportedVersions": '[', "capabilities": '{',
		"_meta": '{', "instructions": '"', "ttlMs": 'n', "cacheScope": '"',
	})
	var resultType string
	var versions []string
	if err != nil || json.Unmarshal(fields["resultType"], &resultType) != nil || resultType != "complete" ||
		json.Unmarshal(fields["supportedVersions"], &versions) != nil || !slices.Contains(versions, version) {
		return errVersion
	}
	capabilities, err := exactTemplateObject(fields["capabilities"], map[string]byte{
		"tools": '{', "resources": '{', "prompts": '{', "logging": '{',
		"completions": '{', "experimental": '{', "extensions": '{', "subscriptions": '{',
	})
	if err != nil || capabilities["tools"] == nil {
		return errTools
	}
	return nil
}

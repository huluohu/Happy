package mcpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"
	"unicode"
)

const localToolCallID = 8

var (
	errLocalToolDefinition = errors.New("mcp_local_tool_not_eligible")
	errLocalToolResult     = errors.New("mcp_local_tool_no_confirmed_text_result_not_retried")
)

// ValidLocalToolTarget validates safe terminal display before permission is solicited.
func ValidLocalToolTarget(port, name string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1024 && n <= 65535 && strconv.Itoa(n) == port && toolName.MatchString(name)
}

// CallLocalZeroArgumentTool is for an operator-owned, previously reviewed endpoint.
// An annotation does not prove provider behavior. The caller must obtain operator
// approval before using this helper. It never follows instructions, sends credentials,
// passes arguments, makes secondary requests after dispatch, or retries.
func CallLocalZeroArgumentTool(ctx context.Context, port, name string) (string, error) {
	if !ValidLocalToolTarget(port, name) {
		return "", ErrEndpoint
	}
	call, close, err := openCatalog(port)
	if err != nil {
		return "", err
	}
	defer close()
	return callReviewedTool(ctx, call, name)
}

func callReviewedTool(ctx context.Context, call catalogRequest, name string) (string, error) {
	if ctx == nil || ctx.Err() != nil || !toolName.MatchString(name) {
		return "", errLocalToolDefinition
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := requireModernTools(ctx, call); err != nil {
		return "", err
	}
	var page json.RawMessage
	if err := call(ctx, verifiedToolNamesID, "", &page); err != nil {
		return "", err
	}
	if !localToolEligible(page, name) {
		return "", errLocalToolDefinition
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var raw json.RawMessage
	if err := call(ctx, localToolCallID, name, &raw); err != nil {
		return "", errLocalToolResult
	}
	if ctx.Err() != nil {
		return "", errLocalToolResult
	}
	return reviewedToolText(raw, false)
}

func reviewedToolText(raw json.RawMessage, standard bool) (string, error) {
	kinds := map[string]byte{"content": '[', "isError": 'b', "_meta": '{'}
	if !standard {
		kinds["resultType"] = '"'
	}
	fields, err := exactTemplateObject(raw, kinds)
	// Accept the spec's optional success flag, but never an error response.
	var kind string
	var blocks []json.RawMessage
	if err != nil || (!standard && (json.Unmarshal(fields["resultType"], &kind) != nil || kind != "complete")) ||
		(fields["isError"] != nil && string(fields["isError"]) != "false") ||
		json.Unmarshal(fields["content"], &blocks) != nil || len(blocks) != 1 {
		return "", errLocalToolResult
	}
	block, err := exactTemplateObject(blocks[0], map[string]byte{"type": '"', "text": '"', "_meta": '{', "annotations": '{'})
	var blockType, output string
	if err != nil || json.Unmarshal(block["type"], &blockType) != nil || blockType != "text" ||
		json.Unmarshal(block["text"], &output) != nil || len(output) > 4096 {
		return "", errLocalToolResult
	}
	for _, r := range output {
		if r != '\n' && (!unicode.IsPrint(r) || r == unicode.ReplacementChar) {
			return "", errLocalToolResult
		}
	}
	return output, nil
}

func localToolEligible(raw json.RawMessage, name string) bool {
	return reviewedToolEligible(raw, name, false)
}

func reviewedToolEligible(raw json.RawMessage, name string, standard bool) bool {
	kinds := map[string]byte{"tools": '[', "nextCursor": '"', "_meta": '{'}
	if !standard {
		kinds["resultType"], kinds["ttlMs"], kinds["cacheScope"] = '"', 'n', '"'
	}
	fields, err := exactTemplateObject(raw, kinds)
	var kind, cursor string
	var tools []json.RawMessage
	if err != nil || (!standard && (json.Unmarshal(fields["resultType"], &kind) != nil || kind != "complete")) ||
		(fields["nextCursor"] != nil && (json.Unmarshal(fields["nextCursor"], &cursor) != nil || cursor != "")) ||
		json.Unmarshal(fields["tools"], &tools) != nil || tools == nil || len(tools) > maxItems {
		return false
	}
	eligible := false
	seen := make(map[string]bool, len(tools))
	for _, data := range tools {
		row, err := exactTemplateObject(data, map[string]byte{
			"name": '"', "inputSchema": '{', "outputSchema": '{', "annotations": '{',
			"description": '"', "title": '"', "icons": '[', "_meta": '{',
		})
		var listed string
		if err != nil || json.Unmarshal(row["name"], &listed) != nil || !toolName.MatchString(listed) || seen[listed] {
			return false
		}
		seen[listed] = true
		if name != listed {
			continue
		}
		if row["outputSchema"] != nil {
			return false
		} // No unimplemented structured-output validation.
		schemaKinds := map[string]byte{"type": '"', "additionalProperties": 'b'}
		if standard {
			schemaKinds["properties"], schemaKinds["required"] = '{', '['
		}
		schema, err := exactTemplateObject(row["inputSchema"], schemaKinds)
		if err != nil || string(schema["type"]) != `"object"` || string(schema["additionalProperties"]) != "false" {
			return false
		}
		var properties map[string]json.RawMessage
		var required []string
		if (schema["properties"] != nil && (json.Unmarshal(schema["properties"], &properties) != nil || len(properties) != 0)) ||
			(schema["required"] != nil && (json.Unmarshal(schema["required"], &required) != nil || len(required) != 0)) {
			return false
		}
		hints, err := exactTemplateObject(row["annotations"], map[string]byte{
			"readOnlyHint": 'b', "destructiveHint": 'b', "idempotentHint": 'b', "openWorldHint": 'b', "title": '"',
		})
		if err != nil || string(hints["readOnlyHint"]) != "true" || string(hints["destructiveHint"]) == "true" || string(hints["openWorldHint"]) == "true" {
			return false
		}
		eligible = true
	}
	return eligible
}

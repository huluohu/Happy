package mcpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	opaqueResource = regexp.MustCompile(`^happy-catalog:[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	ErrDeclined    = errors.New("mcp_catalog_view_not_confirmed")
	ErrNoText      = errors.New("mcp_catalog_no_eligible_plain_text")
)

// View uses one fresh catalog snapshot. Confirmation receives display-only
// choices and selects one ordinal; the body and header use the same private ID.
func View(ctx context.Context, port string, confirm func([]Entry) (int, error)) (string, error) {
	call, close, err := openCatalog(port)
	if err != nil {
		return "", err
	}
	defer close()
	items, _, err := listCatalog(ctx, call)
	if err != nil {
		return "", err
	}
	counts := make(map[string]int, len(items))
	for _, item := range items {
		if opaqueResource.MatchString(item.URI) {
			counts[item.URI]++
		}
	}
	var choices []Entry
	var ids []string
	for _, item := range items[:min(len(items), maxItems)] {
		row, ok := display(item.Entry)
		if ok && item.MIME == "text/plain" && counts[item.URI] == 1 {
			choices = append(choices, row)
			ids = append(ids, item.URI)
		}
	}
	if len(ids) == 0 {
		return "", ErrNoText
	}
	index, err := confirm(choices)
	if err != nil {
		return "", err
	}
	if index < 0 || index >= len(ids) || ctx.Err() != nil {
		return "", ErrDeclined
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	selected := ids[index]
	var result struct {
		ResultType string `json:"resultType"`
		Contents   []struct {
			URI  string          `json:"uri"`
			MIME string          `json:"mimeType"`
			Text *string         `json:"text"`
			Blob json.RawMessage `json:"blob"`
		} `json:"contents"`
	}
	if err := call(ctx, 3, selected, &result); err != nil {
		return "", err
	}
	if result.ResultType != "complete" || len(result.Contents) != 1 {
		return "", errReply
	}
	content := result.Contents[0]
	if content.URI != selected || content.MIME != "text/plain" || content.Text == nil || content.Blob != nil || len(*content.Text) > 8<<10 {
		return "", errReply
	}
	text := strings.ReplaceAll(*content.Text, "\r\n", "\n")
	if strings.Count(text, "\n") >= 120 {
		return "", errReply
	}
	for _, line := range strings.Split(text, "\n") {
		if utf8.RuneCountInString(line) > 240 {
			return "", errReply
		}
		for _, r := range line {
			if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
				return "", errReply
			}
		}
	}
	return text, nil
}

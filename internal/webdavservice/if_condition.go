package webdavservice

import (
	"net/url"
	"strings"
)

// Deliberate closed subset, not a replacement RFC If implementation. Preserve
// legacy single-token parsing; add one untagged token+entity-tag conjunction.
// In particular no Not, OR lists, resource tags or multiple state tokens may
// reach the pinned library's token-only OR lookup as if it had evaluated AND.
type ifCondition struct{ token, etag string }

func parseIfCondition(raw string) (ifCondition, bool) {
	if token, ok := singleLockToken(raw); ok {
		return ifCondition{token: token}, true
	}
	if len(raw) > 4096 {
		return ifCondition{}, false
	}
	s := strings.Trim(raw, " \t")
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return ifCondition{}, false
	}
	s = s[1 : len(s)-1]
	var out ifCondition
	tokenSeen, tagSeen := false, false
	for i := 0; i < 2; i++ {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return ifCondition{}, false
		}
		switch s[0] {
		case '<':
			if tokenSeen {
				return ifCondition{}, false
			}
			end := strings.IndexByte(s, '>')
			if end < 2 {
				return ifCondition{}, false
			}
			token := s[1:end]
			if strings.ContainsAny(token, "<> \t\r\n()[]") {
				return ifCondition{}, false
			}
			for _, b := range []byte(token) {
				if b < 33 || b >= 127 {
					return ifCondition{}, false
				}
			}
			uri, err := url.Parse(token)
			if err != nil || !uri.IsAbs() {
				return ifCondition{}, false
			}
			out.token, tokenSeen = token, true
			s = s[end+1:]
		case '[':
			if tagSeen {
				return ifCondition{}, false
			}
			s = s[1:]
			start := 0
			if strings.HasPrefix(s, "W/") {
				start = 2
			}
			if len(s) <= start || s[start] != '"' {
				return ifCondition{}, false
			}
			end := start + 1
			for ; end < len(s) && s[end] != '"'; end++ {
				b := s[end]
				if b < 33 || b == 127 {
					return ifCondition{}, false
				}
			}
			if end+1 >= len(s) || s[end] != '"' || s[end+1] != ']' {
				return ifCondition{}, false
			}
			out.etag, tagSeen = s[:end+1], true
			s = s[end+2:]
		default:
			return ifCondition{}, false
		}
	}
	return out, tokenSeen && tagSeen && strings.Trim(s, " \t") == ""
}

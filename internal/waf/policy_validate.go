package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

const EngineVersion = "coraza-v3.8.1"

func copyPolicy(p Policy) Policy {
	p.Rules = append([]Rule(nil), p.Rules...)
	xs := append([]Exception(nil), p.Exceptions...)
	for i := range xs {
		xs[i].RuleIDs = append([]int(nil), xs[i].RuleIDs...)
	}
	p.Exceptions = xs
	return p
}
func policyDigest(p Policy) string {
	raw, _ := json.Marshal(struct {
		Engine string `json:"engine"`
		Policy Policy `json:"policy"`
	}{EngineVersion, p})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, c := range []byte(s) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func validate(p Policy) error {
	if p.Version != "coraza-typed-v1" || (p.Mode != "detect" && p.Mode != "enforce") || len(p.Rules) == 0 || len(p.Rules) > 64 || len(p.Exceptions) > 8 || p.MaxRequestBytes < 1 || p.MaxRequestBytes > 1048576 || p.MaxResponseBytes < 1 || p.MaxResponseBytes > 1048576 || p.MaxHeaderBytes < 1024 || p.MaxHeaderBytes > 32768 || p.MaxConcurrent < 1 || p.MaxConcurrent > 16 || p.TimeoutMillis < 10 || p.TimeoutMillis > 5000 {
		return ErrPolicy
	}
	ids := map[int]bool{}
	for _, r := range p.Rules {
		if r.ID < 1000 || r.ID > 99999999 || ids[r.ID] || r.Phase < 1 || r.Phase > 4 || !printable(r.Pattern, 512) || strings.ContainsAny(r.Pattern, "\"\\") || strings.Contains(r.Pattern, "%{") {
			return ErrPolicy
		}
		ids[r.ID] = true
		allowed := false
		switch r.Variable {
		case "REQUEST_URI", "REQUEST_METHOD", "REQUEST_HEADERS", "REMOTE_ADDR":
			allowed = r.Phase == 1 || r.Phase == 2
		case "ARGS", "ARGS_GET", "ARGS_POST", "REQUEST_BODY":
			allowed = r.Phase == 2
		case "RESPONSE_STATUS", "RESPONSE_HEADERS":
			allowed = r.Phase == 3 || r.Phase == 4
		case "RESPONSE_BODY":
			allowed = r.Phase == 4
		}
		if !allowed {
			return ErrPolicy
		}
		switch r.Operator {
		case "detectSQLi", "detectXSS":
			if r.Pattern != "" {
				return ErrPolicy
			}
		case "rx":
			if r.Pattern == "" {
				return ErrPolicy
			}
			if _, e := regexp.Compile(r.Pattern); e != nil {
				return ErrPolicy
			}
		case "contains", "streq", "beginsWith", "endsWith":
			if r.Pattern == "" {
				return ErrPolicy
			}
		default:
			return ErrPolicy
		}
	}
	routes := map[string]bool{}
	for _, x := range p.Exceptions {
		if !strings.Contains(" GET POST PUT PATCH DELETE HEAD OPTIONS ", " "+x.Method+" ") || x.Method == "" || !printable(x.Reason, 256) || x.Reason == "" || len(x.RuleIDs) == 0 || len(x.RuleIDs) > 16 || len(x.Path) > 1024 || !strings.HasPrefix(x.Path, "/") || strings.ContainsAny(x.Path, "%?#\\\r\n") || strings.Contains(x.Path, "//") {
			return ErrPolicy
		}
		u, e := url.ParseRequestURI(x.Path)
		if e != nil || u.Path != x.Path || u.RawQuery != "" || u.RawPath != "" {
			return ErrPolicy
		}
		for _, part := range strings.Split(x.Path, "/") {
			if part == "." || part == ".." {
				return ErrPolicy
			}
		}
		key := x.Method + " " + x.Path
		if routes[key] {
			return ErrPolicy
		}
		routes[key] = true
		seen := map[int]bool{}
		for _, id := range x.RuleIDs {
			if !ids[id] || seen[id] {
				return ErrPolicy
			}
			seen[id] = true
		}
	}
	return nil
}

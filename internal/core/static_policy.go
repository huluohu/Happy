package core

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

type StaticSitePolicy struct {
	Version          string   `json:"version"`
	IndexFiles       []string `json:"indexFiles,omitempty"`
	NotFoundFile     string   `json:"notFoundFile,omitempty"`
	SPAFallback      string   `json:"spaFallback,omitempty"`
	DirectoryListing bool     `json:"directoryListing,omitempty"`
	CacheMode        string   `json:"cacheMode"`
}

func (p *StaticSitePolicy) UnmarshalJSON(raw []byte) error {
	type plain StaticSitePolicy
	return strictObject(raw, map[string]bool{"version": true, "indexFiles": true, "notFoundFile": true, "spaFallback": true, "directoryListing": true, "cacheMode": true}, (*plain)(p))
}
func staticHTMLPath(v string) bool {
	return fs.ValidPath(v) && !strings.ContainsAny(v, "%\\:?#\x00") && !reservedAuthPath(v) && strings.HasPrefix(siteMIME[path.Ext(v)], "text/html") && func() bool {
		for _, seg := range strings.Split(v, "/") {
			if strings.HasPrefix(seg, ".") {
				return false
			}
		}
		return true
	}()
}
func validateStaticSitePolicy(s Spec) error {
	p := s.StaticPolicy
	if p == nil {
		return nil
	}
	if s.Kind != "static" || p.Version != "rebuild-v1" || len(p.IndexFiles) > 4 || (p.CacheMode != "revalidate" && p.CacheMode != "no-store") || p.NotFoundFile != "" && p.SPAFallback != "" {
		return fail("static_policy_invalid")
	}
	seen := map[string]bool{}
	for _, name := range p.IndexFiles {
		if !staticHTMLPath(name) || strings.Contains(name, "/") || seen[name] {
			return fail("static_policy_invalid")
		}
		seen[name] = true
	}
	for _, name := range []string{p.NotFoundFile, p.SPAFallback} {
		if name != "" && !staticHTMLPath(name) {
			return fail("static_policy_invalid")
		}
	}
	return nil
}

// Ensure the new public structures never acquire secret-bearing JSON aliases.
var _ json.Unmarshaler = (*StaticSitePolicy)(nil)

func staticRequestPath(r *http.Request) (string, error) {
	if r.URL == nil || r.URL.IsAbs() || r.URL.Opaque != "" {
		return "", fail("invalid_site_path")
	}
	name, raw := r.URL.Path, strings.ToLower(r.URL.EscapedPath())
	if len(name) > 2048 || !strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:%\x00") || strings.Contains(name, "//") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return "", fail("invalid_site_path")
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." {
			return "", fail("invalid_site_path")
		}
	}
	return name, nil
}

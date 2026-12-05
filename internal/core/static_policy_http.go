package core

import (
	"bytes"
	"html"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

func staticCache(p *StaticSitePolicy) string {
	if p == nil {
		return "public, max-age=60, must-revalidate"
	}
	if p.CacheMode == "no-store" {
		return "no-store"
	}
	return "public, max-age=0, must-revalidate"
}
func validateStaticPolicySnapshot(site *siteSnapshot, p *StaticSitePolicy) error {
	if p == nil {
		return nil
	}
	for _, name := range []string{p.NotFoundFile, p.SPAFallback} {
		if name != "" {
			a, ok := site.files[name]
			if !ok || !strings.HasPrefix(a.mime, "text/html") {
				return fail("static_policy_asset_missing")
			}
		}
	}
	return nil
}
func (site *siteSnapshot) serveWithPolicy(w http.ResponseWriter, r *http.Request, authority string, p *StaticSitePolicy) {
	if p == nil {
		site.serveHTTP(w, r, authority)
		return
	}
	w.Header().Set("Cache-Control", staticCache(p))
	w.Header().Set("Content-Security-Policy", "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if p.CacheMode == "no-store" {
		w = staticNoStoreWriter{w}
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method_unavailable", 405)
		return
	}
	if r.Host != authority {
		http.Error(w, "invalid_site_request", 400)
		return
	}
	name, e := staticRequestPath(r)
	if e != nil {
		http.Error(w, "invalid_site_path", 400)
		return
	}
	if reservedAuthPath(name) {
		http.NotFound(w, r)
		return
	}
	for _, seg := range strings.Split(name, "/") {
		if strings.HasPrefix(seg, ".") {
			http.Error(w, "invalid_site_path", 400)
			return
		}
	}
	name = strings.TrimPrefix(name, "/")
	if asset, ok := site.files[name]; ok {
		serveStaticAsset(w, r, name, asset)
		return
	}
	directory := name == ""
	prefix := strings.TrimSuffix(name, "/") + "/"
	if name == "" {
		prefix = ""
	}
	for key := range site.files {
		if strings.HasPrefix(key, prefix) {
			directory = true
			break
		}
	}
	if directory {
		if name != "" && !strings.HasSuffix(name, "/") {
			location := r.URL.EscapedPath() + "/"
			if r.URL.RawQuery != "" {
				location += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, location, 301)
			return
		}
		for _, index := range p.IndexFiles {
			if asset, ok := site.files[prefix+index]; ok {
				serveStaticAsset(w, r, prefix+index, asset)
				return
			}
		}
		if p.DirectoryListing {
			site.serveListing(w, r, prefix)
			return
		}
	}
	if p.SPAFallback != "" && !directory && path.Ext(name) == "" && acceptsStaticHTML(strings.Join(r.Header.Values("Accept"), ",")) {
		if asset, ok := site.files[p.SPAFallback]; ok {
			r = r.Clone(r.Context())
			r.Header.Del("Range")
			r.Header.Del("If-Range")
			serveStaticAsset(w, r, p.SPAFallback, asset)
			return
		}
	}
	if p.NotFoundFile != "" {
		if asset, ok := site.files[p.NotFoundFile]; ok {
			w.Header().Set("Content-Type", asset.mime)
			w.WriteHeader(404)
			if r.Method != "HEAD" {
				_, _ = w.Write(asset.data)
			}
			return
		}
	}
	http.NotFound(w, r)
}
func acceptsStaticHTML(value string) bool {
	for _, part := range strings.Split(value, ",") {
		kind, params, e := mime.ParseMediaType(strings.TrimSpace(part))
		if e != nil || kind != "text/html" {
			continue
		}
		if q, exists := params["q"]; exists {
			v, e := strconv.ParseFloat(q, 64)
			if e != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1 {
				continue
			}
		}
		return true
	}
	return false
}
func serveStaticAsset(w http.ResponseWriter, r *http.Request, name string, asset siteAsset) {
	if values := r.Header.Values("Range"); len(values) > 1 || len(r.Header.Get("Range")) > 128 || strings.Contains(r.Header.Get("Range"), ",") {
		http.Error(w, "range_unavailable", 416)
		return
	}
	w.Header().Set("Content-Type", asset.mime)
	w.Header().Set("ETag", asset.etag)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(asset.data))
}
func (site *siteSnapshot) serveListing(w http.ResponseWriter, r *http.Request, prefix string) {
	entries := map[string]bool{}
	for name := range site.files {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		tail := strings.TrimPrefix(name, prefix)
		parts := strings.Split(tail, "/")
		if parts[0] == "" || strings.HasPrefix(parts[0], ".") {
			continue
		}
		entry := parts[0]
		if len(parts) > 1 {
			entry += "/"
		}
		entries[entry] = true
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var body strings.Builder
	body.WriteString("<!doctype html><meta charset=\"utf-8\"><title>Directory</title><ul>")
	for _, name := range names {
		href := url.PathEscape(strings.TrimSuffix(name, "/"))
		if strings.HasSuffix(name, "/") {
			href += "/"
		}
		body.WriteString("<li><a href=\"" + html.EscapeString(href) + "\">" + html.EscapeString(name) + "</a></li>")
	}
	body.WriteString("</ul>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method != "HEAD" {
		_, _ = w.Write([]byte(body.String()))
	}
}

type staticNoStoreWriter struct{ http.ResponseWriter }

func (w staticNoStoreWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(status)
}
func (w staticNoStoreWriter) Write(b []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	return w.ResponseWriter.Write(b)
}
func (w staticNoStoreWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

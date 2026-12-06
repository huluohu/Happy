package server

import (
	"embed"
	"net/http"
)

//go:embed regional_assets/*
var regionalStorageAssets embed.FS

func serveRegionalStorageAsset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		problem(w, 405, "method")
		return
	}
	const base = "regional_assets/"
	var file, typ string
	switch name {
	case "/cloud-storage":
		file, typ = "workspace.html", "text/html; charset=utf-8"
	case "/cloud-storage/google-picker":
		file, typ = "picker.html", "text/html; charset=utf-8"
	case "workspace.js", "callback.js", "picker.js", "locales.js":
		file, typ = name, "text/javascript; charset=utf-8"
	case "workspace.css":
		file, typ = name, "text/css; charset=utf-8"
	case "115-open/oauth/callback", "115-reference/oauth/callback", "alipan-reference/oauth/callback", "alipan-open/oauth/callback", "google/oauth/callback", "baidu/oauth/callback", "dropbox/oauth/callback", "dropbox/write/oauth/callback":
		file, typ = "callback.html", "text/html; charset=utf-8"
	default:
		problem(w, 404, "not_found")
		return
	}
	if r.URL.RawQuery != "" && file != "callback.html" {
		problem(w, 400, "invalid_input")
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if file == "workspace.html" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	}
	if file == "picker.html" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' https://apis.google.com; style-src 'self'; connect-src 'self' https://apis.google.com https://www.googleapis.com https://content.googleapis.com; frame-src https://docs.google.com https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Referrer-Policy", "strict-origin")
	}
	w.Header().Set("Content-Type", typ)
	b, e := regionalStorageAssets.ReadFile(base + file)
	if e != nil {
		problem(w, 500, "unavailable")
		return
	}
	w.Write(b)
}

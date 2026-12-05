package server

import (
	"io"
	"net/http"
)

// The cross-site GET never exchanges a code or issues authority. Once this
// inert page is the top-level same-origin document its external script submits
// the code using the unchanged Strict login-intent cookie and Origin checks.
func serveOIDCCallbackPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Happy sign-in</title><p id="status" role="status">Completing sign-in…</p><noscript>JavaScript is required to complete sign-in. Return to Happy to try again.</noscript><script src="/api/oidc/callback-script" defer></script></html>`)
}
func serveOIDCCallbackScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	io.WriteString(w, oidcCallbackScript)
}

const oidcCallbackScript = `"use strict";
(async () => {
 const query = new URL(location.href).searchParams;
 history.replaceState(null, "", location.pathname);
 const status = document.getElementById("status");
 try {
  const allowed = new Set(["state", "code", "iss", "error"]);
  for (const key of query.keys()) {
   if (!allowed.has(key) || query.getAll(key).length !== 1) throw new Error("invalid");
  }
  const state = query.get("state") || "";
  const code = query.get("code") || "";
  const issuer = query.get("iss") || "";
  const error = query.get("error") || "";
  if (!state || state.length > 512 || code.length > 8192 || issuer.length > 2048 || error.length > 128 || (!!code === !!error)) throw new Error("invalid");
  const response = await fetch("/api/oidc/complete", {
   method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
   headers: {"Content-Type": "application/json"},
   body: JSON.stringify({state, code, issuer, error})
  });
  if (!response.ok) throw new Error("failed");
  location.replace("/");
 } catch (_) {
  if (status) status.textContent = "Sign-in failed or expired. Return to Happy to try again.";
 }
})();
`

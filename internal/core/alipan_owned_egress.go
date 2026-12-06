// The native owned profile is not a transport for the official consumer
// service. Keep its request-level boundary independent of TLS and dialing:
// an unused QR preview origin or a data origin may not receive API credentials.
package core

import (
	"net/http"
	"regexp"
	"strings"
)

var alipanOwnedQRStatusPath = regexp.MustCompile(`^/oauth/qrcode/[A-Za-z0-9_-]{1,192}/status$`)

type alipanOwnedEgress struct {
	api, media, upload string
	wire               http.RoundTripper
}

func (p alipanOwnedEgress) RoundTrip(r *http.Request) (*http.Response, error) {
	denied := func() (*http.Response, error) {
		if r != nil && r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, fail("alipan_owned_egress_refused")
	}
	if r == nil || r.URL == nil || r.Context().Err() != nil || p.wire == nil {
		return denied()
	}
	u := r.URL
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawPath != "" ||
		u.Fragment != "" || u.RawFragment != "" || (r.Host != "" && r.Host != u.Host) {
		return denied()
	}
	var bearer []string
	for name, values := range r.Header {
		switch {
		case strings.EqualFold(name, "Cookie"), strings.EqualFold(name, "Cookie2"), strings.EqualFold(name, "Proxy-Authorization"):
			return denied()
		case strings.EqualFold(name, "Authorization"):
			// No differently cased duplicate credential headers.
			if name != "Authorization" || len(values) != 1 {
				return denied()
			}
			bearer = values
		}
	}
	switch u.Scheme + "://" + u.Host {
	case p.api:
		if u.RawQuery != "" || u.ForceQuery {
			return denied()
		}
		needBearer, allowed := false, false
		switch u.Path {
		case "/oauth/authorize/qrcode", "/oauth/access_token":
			allowed = r.Method == http.MethodPost
		case "/oauth/users/scopes":
			needBearer, allowed = true, r.Method == http.MethodGet
		case "/adrive/v1.0/user/getDriveInfo", "/adrive/v1.0/openFile/list", "/adrive/v1.0/openFile/get", "/adrive/v1.0/openFile/getDownloadUrl":
			needBearer, allowed = true, r.Method == http.MethodPost
		case "/adrive/v1.0/openFile/create", "/adrive/v1.0/openFile/complete", "/adrive/v1.0/openFile/listUploadedParts":
			needBearer, allowed = true, p.upload != "" && r.Method == http.MethodPost
		default:
			allowed = r.Method == http.MethodGet && alipanOwnedQRStatusPath.MatchString(u.Path)
		}
		if !allowed || needBearer != (len(bearer) != 0) ||
			(needBearer && (!strings.HasPrefix(bearer[0], "Bearer ") || len(bearer[0]) <= len("Bearer "))) {
			return denied()
		}
	case p.media:
		if r.Method != http.MethodGet || len(bearer) != 0 {
			return denied()
		}
	case p.upload:
		if r.Method != http.MethodPut || len(bearer) != 0 {
			return denied()
		}
	default:
		return denied()
	}
	return p.wire.RoundTrip(r)
}

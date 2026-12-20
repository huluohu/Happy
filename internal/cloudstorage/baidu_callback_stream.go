package cloudstorage

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

// baiduCallbackStreamResult reads exactly one process input. The caller
// must supply a transport dedicated to the pinned local callback endpoint;
// there is deliberately no default HTTP transport. The input cannot select
// a host, path, header or method. Never return provider-supplied text.
func baiduCallbackStreamResult(parent context.Context, callback string, in io.Reader, local http.RoundTripper) baiduCallbackOutcome {
	target, _, err := fixedBaiduLoopback(callback)
	if err != nil || target.Hostname() != "127.0.0.1" || in == nil || local == nil || parent.Err() != nil {
		return baiduCallbackInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(in, 12001))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 12000 {
		return baiduCallbackInvalid
	}
	// The HTTP transport must not reinterpret raw input as another
	// request line or URL fragment. Encoded values are checked by the
	// OAuth callback handler; it is the only authority on user consent.
	if strings.IndexFunc(string(raw), func(r rune) bool {
		return r <= ' ' || r >= 0x7f || r == '#'
	}) >= 0 {
		return baiduCallbackInvalid
	}
	target.RawQuery = string(raw)
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return baiduCallbackInvalid
	}
	out.Header.Set("User-Agent", "")
	out.Close = true
	resp, err := local.RoundTrip(out)
	if err != nil || resp == nil {
		return baiduCallbackInactive
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if ctx.Err() != nil {
		return baiduCallbackInactive
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return baiduCallbackReceived
	case http.StatusForbidden:
		return baiduCallbackDeclined
	case http.StatusBadRequest:
		return baiduCallbackInvalid
	default:
		return baiduCallbackInactive
	}
}

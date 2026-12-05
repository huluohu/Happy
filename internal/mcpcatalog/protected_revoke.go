package mcpcatalog

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

var errMCPRevocationUnconfirmed = errors.New("mcp_provider_revocation_unconfirmed")
var revocationPath = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,127}$`)
var publicClient = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

// ValidateRevocation binds credentials to the operator-provided HTTPS
// endpoint on the same authority and pinned CA, never a URL supplied over wire.
func (p *ProtectedCatalog) ValidateRevocation(endpoint, clientID string) bool {
	if p == nil || p.roots == nil || !publicClient.MatchString(clientID) {
		return false
	}
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Host == p.authority && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && u.RawPath == "" &&
		u.String() == endpoint && path.Clean(u.Path) == u.Path && revocationPath.MatchString(u.Path) &&
		!strings.Contains(u.Path, "//") && endpoint != p.endpoint
}

// RequestAccessTokenRevocation sends one RFC 7009 request for a manually
// supplied public-client access token, after explicit caller approval. HTTP
// 200 acknowledges the request; it does not independently prove invalidation.
func (p *ProtectedCatalog) RequestAccessTokenRevocation(ctx context.Context, endpoint, clientID string) error {
	if ctx == nil || ctx.Err() != nil || p == nil || p.token == "" || !p.ValidateRevocation(endpoint, clientID) {
		return errMCPRevocationUnconfirmed
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fields := url.Values{
		"token": {p.token}, "client_id": {clientID}, "token_type_hint": {"access_token"},
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(fields.Encode()))
	if err != nil {
		return errMCPRevocationUnconfirmed
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cache-Control", "no-store")
	client, close := p.makeClient()
	defer close()
	res, err := client.Transport.RoundTrip(r) // No redirects, refresh or retry.
	if err != nil {
		return errMCPRevocationUnconfirmed
	}
	defer res.Body.Close()
	if ctx.Err() != nil || res.StatusCode != http.StatusOK {
		return errMCPRevocationUnconfirmed
	}
	return nil
}

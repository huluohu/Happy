package onedrive

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const maxOAuthResponse = 64 << 10

type oauthTokenResponse struct {
	Access   string `json:"access_token"`
	Scope    string `json:"scope"`
	Type     string `json:"token_type"`
	Expiry   int    `json:"expires_in"`
	Identity string `json:"id_token"`
}

// decodeOAuthResponse rejects ambiguous top-level fields before assigning
// permissions. A case variant cannot alias or replace a canonical key.
func decodeOAuthResponse(resp *http.Response) (oauthTokenResponse, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oauthTokenResponse{}, ErrConsent
	}
	raw, e := boundedRead(resp.Body, maxOAuthResponse)
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return oauthTokenResponse{}, ErrConsent
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if top, e := d.Token(); e != nil || top != json.Delim('{') {
		return oauthTokenResponse{}, ErrConsent
	}
	seen := make(map[string]bool)
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || key == "" || len(key) > 128 || len(seen) >= 32 {
			return oauthTokenResponse{}, ErrConsent
		}
		folded := strings.ToLower(key)
		if seen[folded] || folded == "refresh_token" || folded == "error" {
			return oauthTokenResponse{}, ErrConsent
		}
		switch folded {
		case "access_token", "token_type", "scope", "expires_in", "id_token":
			if key != folded {
				return oauthTokenResponse{}, ErrConsent
			}
		}
		seen[folded] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return oauthTokenResponse{}, ErrConsent
		}
	}
	if end, e := d.Token(); e != nil || end != json.Delim('}') {
		return oauthTokenResponse{}, ErrConsent
	}
	if _, e := d.Token(); e != io.EOF {
		return oauthTokenResponse{}, ErrConsent
	}
	var parsed oauthTokenResponse
	if json.Unmarshal(raw, &parsed) != nil {
		return oauthTokenResponse{}, ErrConsent
	}
	return parsed, nil
}

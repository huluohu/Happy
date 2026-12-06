package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"happy.local/happy/internal/core"
)

const ownerLoginCheckCommand = "owner-login-check"

var errOwnerLoginCheckUsage = errors.New("owner_login_check_usage")
var errOwnerLoginCheckFailed = errors.New("owner_login_check_failed")

type ownerTCPRule struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Listen  string `json:"listen"`
	Target  string `json:"target"`
	Enabled *bool  `json:"enabled"`
}

func (r ownerTCPRule) valid() bool {
	return r.Kind == "tcp" && r.Name != "" && len(r.Name) <= 128 &&
		r.Listen != "" && len(r.Listen) <= 256 && r.Target != "" && len(r.Target) <= 256 && r.Enabled != nil
}

func ownerTCPRuleMatches(state []byte, expected ownerTCPRule) bool {
	if !expected.valid() {
		return false
	}
	var inventory struct {
		Services []struct {
			ownerTCPRule
			ReportedKind json.RawMessage `json:"kind"`
		} `json:"services"`
	}
	if json.Unmarshal(state, &inventory) != nil {
		return false
	}
	found := false
	for _, row := range inventory.Services {
		if row.Name != expected.Name {
			continue
		}
		// Legacy TCP records omit kind in the authenticated state response.
		// Accept only omission or explicit TCP here; the requested rule still
		// must explicitly say TCP. Do not normalize a null or another kind.
		if row.ReportedKind != nil && string(row.ReportedKind) != `"tcp"` {
			return false
		}
		row.ownerTCPRule.Kind = "tcp"
		if found || !row.valid() || row.Listen != expected.Listen || row.Target != expected.Target ||
			*row.Enabled != *expected.Enabled {
			return false
		}
		found = true
	}
	return found
}

// For use inside the exact inspected container. Neither a proxy nor a
// redirected request may receive the credentials or the resulting session.
func runOwnerLoginCheck(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 2 || args[0] != "--listen" || !validManagementAddress(args[1]) {
		return errOwnerLoginCheckUsage
	}
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	defer clear(raw)
	if err != nil || len(raw) > 4096 {
		return errOwnerLoginCheckUsage
	}
	credentials := struct {
		Username string        `json:"username"`
		Password string        `json:"password"`
		TCPRule  *ownerTCPRule `json:"tcpRule,omitempty"`
	}{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&credentials) != nil || decoder.Decode(new(any)) != io.EOF ||
		credentials.Username == "" || credentials.Password == "" ||
		(credentials.TCPRule != nil && !credentials.TCPRule.valid()) {
		return errOwnerLoginCheckUsage
	}
	payload, err := json.Marshal(map[string]string{"username": credentials.Username, "password": credentials.Password})
	if err != nil {
		return errOwnerLoginCheckFailed
	}
	defer clear(payload)
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: time.Second}).DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ResponseHeaderTimeout:  2 * time.Second,
		MaxResponseHeaderBytes: 8192,
	}
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "http://" + args[1]
	call := func(c *http.Client, method, path string, body []byte, cookie *http.Cookie, want int) ([]byte, error) {
		req, err := http.NewRequest(method, origin+path, bytes.NewReader(body))
		if err != nil {
			return nil, errOwnerLoginCheckFailed
		}
		req.Header.Set("Origin", origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		response, err := c.Do(req)
		if err != nil {
			return nil, errOwnerLoginCheckFailed
		}
		defer response.Body.Close()
		limit := 8192
		if path == "/api/state" {
			limit = 1 << 20
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
		if err != nil || len(data) > limit || response.StatusCode != want {
			clear(data)
			return nil, errOwnerLoginCheckFailed
		}
		return data, nil
	}
	mode, err := call(client, "GET", "/api/auth/mode", nil, nil, http.StatusOK)
	if err != nil || !bytes.Equal(bytes.TrimSpace(mode), []byte(`{"kind":"local-account"}`)) {
		return errOwnerLoginCheckFailed
	}
	// A login intent has been created. Clear it after refusal or sign-out.
	exitAttempted := false
	defer func() {
		if !exitAttempted {
			_, _ = call(client, "POST", "/api/logout", []byte("{}"), nil, http.StatusOK)
		}
	}()
	if _, err := call(client, "POST", "/api/login", payload, nil, http.StatusOK); err != nil {
		return err
	}
	endpoint, _ := http.NewRequest("GET", origin+"/api/account/me", nil)
	var session *http.Cookie
	for _, cookie := range jar.Cookies(endpoint.URL) {
		if cookie.Name == core.ManagementCookieName {
			session = cookie
		}
	}
	if session == nil {
		return errOwnerLoginCheckFailed
	}
	profile, err := call(client, "GET", "/api/account/me", nil, nil, http.StatusOK)
	var report struct {
		Identity struct {
			Kind, Role, Username string
			Scoped               *bool
		}
	}
	owner := err == nil && json.Unmarshal(profile, &report) == nil &&
		report.Identity.Kind == "local-account" && report.Identity.Role == "owner" &&
		report.Identity.Scoped != nil && !*report.Identity.Scoped &&
		strings.EqualFold(report.Identity.Username, credentials.Username)
	clear(profile)
	var ruleVerified bool
	if owner && credentials.TCPRule != nil {
		state, err := call(client, "GET", "/api/state", nil, nil, http.StatusOK)
		ruleVerified = err == nil && ownerTCPRuleMatches(state, *credentials.TCPRule)
		clear(state)
	}
	exitAttempted = true
	if _, err := call(client, "POST", "/api/logout", []byte("{}"), nil, http.StatusOK); err != nil {
		return err
	}
	replay := *client
	replay.Jar = nil
	if _, err := call(&replay, "GET", "/api/account/me", nil, session, http.StatusUnauthorized); err != nil ||
		!owner || (credentials.TCPRule != nil && !ruleVerified) {
		return errOwnerLoginCheckFailed
	}
	result := "owner_login_verified_and_signed_out"
	if ruleVerified {
		result = "owner_login_and_tcp_rule_verified_and_signed_out"
	}
	_, err = fmt.Fprintln(output, result)
	return err
}

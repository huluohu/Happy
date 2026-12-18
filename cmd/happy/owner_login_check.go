package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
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

type ownerFolderFile struct {
	fb.FolderDownloadRequest
	Bytes *int64 `json:"bytes"`
}

var ownerFolderParent = regexp.MustCompile("^(root|d-[0-9a-f]{32})$")
var ownerFolderID = regexp.MustCompile("^f-[0-9a-f]{32}$")
var ownerFolderDigest = regexp.MustCompile("^[0-9a-f]{64}$")

func (f ownerFolderFile) valid() bool {
	return ownerFolderParent.MatchString(f.Parent) && ownerFolderID.MatchString(f.FileID) &&
		ownerFolderDigest.MatchString(f.SHA256) && f.Revision > 0 && f.Bytes != nil &&
		*f.Bytes >= 0 && *f.Bytes <= fb.MaxMountedFolderMediaBytes
}

func ownerReadExactFolderFile(client *http.Client, origin, stamp string, f ownerFolderFile) bool {
	if !ownerFolderDigest.MatchString(stamp) || !f.valid() {
		return false
	}
	body, err := json.Marshal(f.FolderDownloadRequest)
	if err != nil {
		return false
	}
	req, err := http.NewRequest("POST", origin+"/api/files/folders/download", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Happy-Session", stamp)
	downloader := *client
	downloader.Timeout = fb.TransferTimeout
	res, err := downloader.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength != *f.Bytes ||
		res.Header.Get("Content-Type") != "application/octet-stream" || res.Header.Get("Content-Encoding") != "" ||
		res.Uncompressed || len(res.TransferEncoding) != 0 {
		return false
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(res.Body, *f.Bytes+1))
	return err == nil && n == *f.Bytes && hex.EncodeToString(digest.Sum(nil)) == f.SHA256
}

// For use inside the exact inspected container. Neither a proxy nor a
// redirected request may receive the credentials or the resulting session.
func runOwnerLoginCheck(args []string, input io.Reader, output io.Writer) error {
	if (len(args) != 2 && len(args) != 6) || args[0] != "--listen" || !validManagementAddress(args[1]) || input == nil || output == nil {
		return errOwnerLoginCheckUsage
	}
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	defer clear(raw)
	if err != nil || len(raw) > 4096 {
		return errOwnerLoginCheckUsage
	}
	credentials := struct {
		Username string           `json:"username"`
		Password string           `json:"password"`
		TCPRule  *ownerTCPRule    `json:"tcpRule,omitempty"`
		Folder   *ownerFolderFile `json:"folder,omitempty"`
	}{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&credentials) != nil || decoder.Decode(new(any)) != io.EOF ||
		credentials.Username == "" || credentials.Password == "" ||
		(credentials.TCPRule != nil && !credentials.TCPRule.valid()) ||
		(len(args) == 6) != (credentials.Folder != nil) ||
		(credentials.Folder != nil && (!credentials.Folder.valid() || credentials.TCPRule != nil)) {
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
	origin := "http://" + args[1]
	if credentials.Folder != nil {
		_, port, splitErr := net.SplitHostPort(args[1])
		if splitErr != nil || args[1] != "127.0.0.1:"+port || args[2] != "--management-origin" ||
			args[3] != "https://localhost:"+port || args[4] != "--management-ca" || args[5] == "" {
			return errOwnerLoginCheckUsage
		}
		roots, e := core.LoadPrivateManagementCA(args[5])
		if e != nil || roots == nil {
			return errOwnerLoginCheckFailed
		}
		origin = args[3]
		transport, e = localManagementProbeTransport(args[1], origin, "")
		if e != nil {
			return errOwnerLoginCheckFailed
		}
		transport.TLSClientConfig.RootCAs = roots
		transport.DisableCompression = true
	}
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
		Session struct {
			Stamp string `json:"stamp"`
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
	folderVerified := owner && credentials.Folder != nil && ownerReadExactFolderFile(client, origin, report.Session.Stamp, *credentials.Folder)
	exitAttempted = true
	if _, err := call(client, "POST", "/api/logout", []byte("{}"), nil, http.StatusOK); err != nil {
		return err
	}
	replay := *client
	replay.Jar = nil
	if _, err := call(&replay, "GET", "/api/account/me", nil, session, http.StatusUnauthorized); err != nil ||
		!owner || (credentials.TCPRule != nil && !ruleVerified) || (credentials.Folder != nil && !folderVerified) {
		return errOwnerLoginCheckFailed
	}
	result := "owner_login_verified_and_signed_out"
	if ruleVerified {
		result = "owner_login_and_tcp_rule_verified_and_signed_out"
	} else if folderVerified {
		result = "owner_login_and_original_file_verified_and_signed_out"
	}
	_, err = fmt.Fprintln(output, result)
	return err
}

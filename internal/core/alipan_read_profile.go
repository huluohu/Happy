package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/jsonbound"
)

// LoadAlipanOwnedReadProfile enables the callable deployment path for owned
// testing only. It cannot connect to any vendor or issue a write grant.
func LoadAlipanOwnedReadProfile(profile, data, origin string) (*cloudstorage.BrowserConnection, error) {
	return loadAlipanOwnedProfile(profile, data, origin, false)
}

// LoadAlipanOwnedWriteProfile accepts only the separate explicit owned writer
// configuration. A read profile can never enable this constructor.
func LoadAlipanOwnedWriteProfile(profile, data, origin string) (*cloudstorage.BrowserConnection, error) {
	return loadAlipanOwnedProfile(profile, data, origin, true)
}

func loadAlipanOwnedProfile(profile, data, origin string, write bool) (*cloudstorage.BrowserConnection, error) {
	bad := func() (*cloudstorage.BrowserConnection, error) {
		code := "alipan_read_profile_invalid"
		if write {
			code = "alipan_write_profile_invalid"
		}
		return nil, fail(code)
	}
	data, e := filepath.Abs(data)
	if e != nil {
		return bad()
	}
	data, e = filepath.EvalSymlinks(data)
	if e != nil {
		return bad()
	}
	external := func(p string) bool {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return false
		}
		effective, e := filepath.EvalSymlinks(p)
		if e != nil || effective != p {
			return false
		}
		r, e := filepath.Rel(data, p)
		return e == nil && strings.HasPrefix(r, ".."+string(filepath.Separator))
	}
	if !external(profile) {
		return bad()
	}
	raw, e := readLocalPrivateInput(profile, 8192)
	if e != nil {
		return bad()
	}
	defer clear(raw)
	var p struct {
		Version            int    `json:"version"`
		Mode               string `json:"mode"`
		Client             string `json:"clientId"`
		Account            string `json:"accountId"`
		Drive              string `json:"driveId"`
		Folder             string `json:"folderId"`
		API                string `json:"apiOrigin"`
		QR                 string `json:"qrOrigin"`
		Media              string `json:"mediaOrigin"`
		CA                 string `json:"caFile"`
		Fingerprint        string `json:"caSha256"`
		Upload             string `json:"uploadOrigin"`
		Journal            string `json:"journalDirectory"`
		Identity           string `json:"journalIdentity"`
		JournalFingerprint string `json:"journalFingerprint"`
	}
	fields := map[string]bool{"version": true, "mode": true, "clientId": true, "accountId": true, "driveId": true, "folderId": true, "apiOrigin": true, "qrOrigin": true, "mediaOrigin": true, "caFile": true, "caSha256": true}
	mode := "owned-reference"
	// A plain read profile cannot acquire journal access by adding a path.
	// Select the explicit read-only grammar, then validate the entire object
	// (including duplicate/unknown keys) below before opening the journal.
	var kind struct {
		Mode string `json:"mode"`
	}
	recoverFile := !write && json.Unmarshal(raw, &kind) == nil && kind.Mode == "owned-recovery-reference"
	if recoverFile {
		mode = "owned-recovery-reference"
		fields["journalDirectory"], fields["journalIdentity"], fields["journalFingerprint"] = true, true, true
	}
	if write {
		mode = "owned-write-reference"
		for _, key := range []string{"uploadOrigin", "journalDirectory", "journalIdentity", "journalFingerprint"} {
			fields[key] = true
		}
	}
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || strictObject(raw, fields, &p) != nil || p.Version != 1 || p.Mode != mode || !external(p.CA) || p.CA == profile {
		return bad()
	}
	addrs := map[string]bool{}
	fixedHost := func(endpoint string, management bool) (*url.URL, bool) {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" ||
			(u.Hostname() != "127.0.0.1" && (!management || u.Hostname() != "localhost")) ||
			u.User != nil || u.Host != u.Hostname()+":"+u.Port() || endpoint != "https://"+u.Host {
			return nil, false
		}
		n, e := strconv.Atoi(u.Port())
		return u, e == nil && n >= 1024 && n <= 65535 && strconv.Itoa(n) == u.Port()
	}
	local, ok := fixedHost(origin, true)
	if !ok {
		return bad()
	}
	origins := []string{p.API, p.QR, p.Media}
	if write || recoverFile {
		inside := func(path, base string) bool {
			r, e := filepath.Rel(base, path)
			return e != nil || !(r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)))
		}
		if !external(p.Journal) || inside(data, p.Journal) || inside(profile, p.Journal) || inside(p.CA, p.Journal) ||
			!cloudstorage.ValidBaiduUploadJournalIdentity(p.Identity) || !cloudstorage.ValidBaiduUploadJournalIdentity(p.JournalFingerprint) ||
			(write && (p.Upload == p.API || p.Upload == p.QR || p.Upload == p.Media)) {
			return bad()
		}
		j, e := openLocalPrivateInputRoot(p.Journal)
		if e != nil {
			return bad()
		}
		if e = j.Close(); e != nil {
			return bad()
		}
		if write {
			origins = append(origins, p.Upload)
		}
	}
	for _, endpoint := range origins {
		u, ok := fixedHost(endpoint, false)
		if !ok || u.Port() == local.Port() {
			return bad()
		}
		// QR cards may have their own browser origin, but Happy itself
		// never calls that peer (unless it is the approved API origin).
		if endpoint != p.QR || endpoint == p.API {
			addrs[u.Host] = true
		}
	}
	if p.API == p.Media || p.QR == p.Media {
		return bad()
	}
	ca, e := readLocalPrivateInput(p.CA, 8192)
	if e != nil {
		return bad()
	}
	defer clear(ca)
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return bad()
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if e != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.CheckSignatureFrom(cert) != nil {
		return bad()
	}
	fp := sha256.Sum256(cert.Raw)
	if p.Fingerprint != hex.EncodeToString(fp[:]) {
		return bad()
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	dial := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if !addrs[address] || (network != "tcp" && network != "tcp4") {
				return nil, fail("alipan_read_origin_refused")
			}
			return dial.DialContext(ctx, "tcp4", address)
		},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		DisableCompression: true, MaxConnsPerHost: 4,
	}
	guarded := alipanOwnedEgress{api: p.API, media: p.Media, upload: p.Upload, wire: tr}
	var c *cloudstorage.BrowserConnection
	if write {
		c, e = cloudstorage.NewAlipanOwnedNativeWriteProfile(p.API, p.Media, origin, p.QR, p.Upload, p.Client, p.Account, p.Drive, p.Folder, p.Journal, p.Identity, p.JournalFingerprint, guarded)
	} else if recoverFile {
		c, e = cloudstorage.NewAlipanOwnedNativeRecoveryProfile(p.API, p.Media, origin, p.QR, p.Client, p.Account, p.Drive, p.Folder, p.Journal, p.Identity, p.JournalFingerprint, guarded)
	} else {
		c, e = cloudstorage.NewAlipanOwnedReadProfile(p.API, p.Media, origin, p.QR, p.Client, p.Account, p.Drive, p.Folder, guarded)
	}
	if e != nil {
		return bad()
	}
	return c, nil
}

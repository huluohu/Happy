package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/jsonbound"
)

const davFTPSServiceID = "native-dav-ftps-snapshot"

var errDAVFTPSInput = errors.New("dav_ftps_input")
var errDAVFTPSChanged = errors.New("dav_ftps_authority_changed")

type davFTPSProfile struct {
	Version       int      `json:"version"`
	Mode          string   `json:"mode,omitempty"`
	SourceID      string   `json:"sourceId"`
	Folder        []string `json:"folder"`
	ControlListen string   `json:"controlListen"`
	PrivateClient string   `json:"privateClient,omitempty"`
	TLSMode       string   `json:"tlsMode,omitempty"`
	PassiveFirst  int      `json:"passiveFirst"`
	PassiveLast   int      `json:"passiveLast"`
}
type davFTPSSummary struct {
	Mode               string   `json:"mode"`
	State              string   `json:"state"`
	Approve            string   `json:"approve"`
	SourceID           string   `json:"sourceId"`
	Collection         string   `json:"collection"`
	Folder             []string `json:"folder"`
	Listener           string   `json:"listener"`
	Client             string   `json:"client"`
	TLSMode            string   `json:"tlsMode"`
	PassiveFirst       int      `json:"passiveFirst"`
	PassiveLast        int      `json:"passiveLast"`
	LeafSHA256         string   `json:"leafSha256"`
	Files              int      `json:"files"`
	SkippedDirectories int      `json:"skippedDirectories"`
}
type davFTPSAuth struct {
	user, pass [32]byte
	peer       netip.Addr
	check      func() bool
}
type davFTPSAccess struct{ ctx context.Context }

func (a davFTPSAccess) ServiceID() string              { return davFTPSServiceID }
func (a davFTPSAccess) SubjectID() string              { return "snapshot-reader" }
func (a davFTPSAccess) Context() context.Context       { return a.ctx }
func (a davFTPSAccess) Check() error                   { return a.ctx.Err() }
func (davFTPSAccess) AdmitMutation(func() error) error { return ftpservice.ErrPolicy }
func (davFTPSAccess) Close()                           {}
func (a davFTPSAuth) Authenticate(ctx context.Context, ip netip.Addr, user, password string) (ftpservice.Access, error) {
	u, p := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(password))
	if ctx.Err() != nil || ip != a.peer ||
		subtle.ConstantTimeCompare(u[:], a.user[:])&subtle.ConstantTimeCompare(p[:], a.pass[:]) != 1 ||
		!a.check() {
		return nil, ftpservice.ErrPolicy
	}
	return davFTPSAccess{ctx}, nil
}

// NativeDAVFTPS serves an in-memory, verified read-only view of one explicitly
// selected registered WebDAV folder. Start only after all bytes are captured.
func NativeDAVFTPS(parent context.Context, action, data, managementPort, profilePath, readerDir, accountPath, tlsPath, approved string, output io.Writer) error {
	if parent == nil || parent.Err() != nil || output == nil {
		return errDAVFTPSInput
	}
	for _, p := range []string{data, profilePath, readerDir, accountPath, tlsPath} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errDAVFTPSInput
		}
	}
	if profilePath == accountPath || accountPath == tlsPath || profilePath == tlsPath {
		return errDAVFTPSInput
	}
	profileRaw, err := readLocalPrivateInput(profilePath, 8192)
	if err != nil {
		return errDAVFTPSInput
	}
	profileHash := sha256.Sum256(profileRaw)
	var profile davFTPSProfile
	if !utf8.Valid(profileRaw) || !jsonbound.ValidUnicodeEscapes(profileRaw) ||
		strictObject(profileRaw, map[string]bool{"version": true, "mode": true, "sourceId": true, "folder": true, "controlListen": true, "privateClient": true, "tlsMode": true, "passiveFirst": true, "passiveLast": true}, &profile) != nil ||
		profile.Version != 1 || profile.SourceID == "" || profile.Folder == nil {
		return errDAVFTPSInput
	}
	if profile.Mode == "" {
		profile.Mode = "snapshot"
	}
	if profile.Mode != "snapshot" && profile.Mode != "live" {
		return errDAVFTPSInput
	}
	if profile.TLSMode == "" {
		profile.TLSMode = "explicit"
	}
	if profile.TLSMode != "explicit" && profile.TLSMode != "implicit" {
		return errDAVFTPSInput
	}
	address, err := netip.ParseAddrPort(profile.ControlListen)
	mgmt, mgErr := strconv.Atoi(managementPort)
	if err != nil || mgErr != nil || address.String() != profile.ControlListen || address.Port() < 1024 ||
		int(address.Port()) == mgmt || profile.PassiveFirst < 1024 || profile.PassiveLast < profile.PassiveFirst ||
		profile.PassiveLast > 65535 || profile.PassiveLast-profile.PassiveFirst > 7 ||
		int(address.Port()) >= profile.PassiveFirst && int(address.Port()) <= profile.PassiveLast ||
		mgmt >= profile.PassiveFirst && mgmt <= profile.PassiveLast {
		return errDAVFTPSInput
	}
	private := profile.PrivateClient != ""
	peer := netip.MustParseAddr("127.0.0.1")
	tlsHost := "localhost"
	if private {
		peer, err = netip.ParseAddr(profile.PrivateClient)
		if err != nil || peer.String() != profile.PrivateClient || !ftpservice.PrivatePair(address.Addr(), peer) {
			return errDAVFTPSInput
		}
		tlsHost = address.Addr().String()
	} else if address.Addr() != peer {
		return errDAVFTPSInput
	}
	registry, err := OpenNativeDAVRegistry(data, managementPort)
	if err != nil {
		return err
	}
	c, revision, err := registry.Catalog()
	if err != nil {
		return err
	}
	selected, ok := c.Source(profile.SourceID)
	if !ok || davsource.ValidateNativeFolderPath(selected.Collection, profile.Folder) != nil {
		return errDAVFTPSInput
	}
	endpoint, err := url.Parse(selected.Collection)
	if err != nil {
		return errDAVFTPSInput
	}
	providerPort, _ := strconv.Atoi(endpoint.Port())
	if providerPort == int(address.Port()) || providerPort >= profile.PassiveFirst && providerPort <= profile.PassiveLast {
		return errDAVFTPSInput
	}
	ca, err := x509.ParseCertificate(selected.CA)
	if err != nil {
		return errDAVFTPSInput
	}
	readers, err := OpenNativeDAVCredentialDirectory(readerDir, data)
	if err != nil {
		return errDAVFTPSInput
	}
	reader, err := readers.Load(selected)
	if err != nil || reader == nil {
		return davsource.ErrAccessDenied
	}

	username, password, err := readSMBLocalCredential(accountPath)
	if err != nil {
		return errDAVFTPSInput
	}
	uHash, pHash := sha256.Sum256([]byte(username)), sha256.Sum256([]byte(password))
	password = ""
	tlsRaw, err := readLocalPrivateInput(tlsPath, 96<<10)
	if err != nil {
		return errDAVFTPSInput
	}
	tlsHash := sha256.Sum256(tlsRaw)
	cert, key, chain, err := managementTLSMaterial(tlsRaw, tlsHost)
	clear(tlsRaw)
	if err != nil {
		return errDAVFTPSInput
	}
	defer clear(key)
	_, expires, err := managementTLSChain(chain, tlsHost, time.Now())
	if err != nil {
		return errDAVFTPSInput
	}
	material, err := tls.X509KeyPair(cert, key)
	clear(key)
	if err != nil {
		return errDAVFTPSInput
	}
	leaf := sha256.Sum256(chain[0].Raw)
	binding, _ := json.Marshal(struct {
		Profile  [32]byte
		Revision [32]byte
		Leaf     [32]byte
		Paths    []string
	}{profileHash, revision, leaf, []string{data, profilePath, readers.path, accountPath, tlsPath}})
	approval := sha256.Sum256(binding)
	summary := davFTPSSummary{Mode: profile.Mode, State: "review", Approve: hex.EncodeToString(approval[:]), SourceID: profile.SourceID,
		Collection: selected.Collection, Folder: profile.Folder, Listener: profile.ControlListen, Client: peer.String(), TLSMode: profile.TLSMode,
		PassiveFirst: profile.PassiveFirst, PassiveLast: profile.PassiveLast, LeafSHA256: hex.EncodeToString(leaf[:])}
	emit := json.NewEncoder(output).Encode
	if action == "inspect" {
		return emit(summary)
	}
	if action != "serve" || approved != summary.Approve {
		return errDAVFTPSInput
	}
	check := func() bool {
		if parent.Err() != nil || !time.Now().Before(expires) {
			return false
		}
		raw, err := readLocalPrivateInput(profilePath, 8192)
		if err != nil || sha256.Sum256(raw) != profileHash {
			return false
		}
		raw, err = readLocalPrivateInput(tlsPath, 96<<10)
		match := err == nil && sha256.Sum256(raw) == tlsHash
		clear(raw)
		if !match {
			return false
		}
		_, rev, err := registry.Catalog()
		if err != nil || rev != revision {
			return false
		}
		current, err := readers.Load(selected)
		if err != nil || !reader.Matches(current) {
			return false
		}
		username, password, err := readSMBLocalCredential(accountPath)
		return err == nil && sha256.Sum256([]byte(username)) == uHash && sha256.Sum256([]byte(password)) == pHash
	}
	capture, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	var archive bytes.Buffer
	defer func() { clear(archive.Bytes()) }()
	alive := func() error {
		if capture.Err() != nil || !check() {
			return errDAVFTPSChanged
		}
		return nil
	}
	var share ftpservice.Resources
	var fileCount, skipped int
	if profile.Mode == "live" {
		listLive := func(ctx context.Context, rel []string) ([]davsource.SizedEntry, error) {
			if ctx.Err() != nil || !check() {
				return nil, errDAVFTPSChanged
			}
			folder := append(slices.Clone(profile.Folder), rel...)
			rows, err := davsource.ListNativeSizedFolder(ctx, selected.Collection, folder, ca, reader, selected.PrivateLAN, selected.PrivateIP)
			if err != nil {
				return nil, err
			}
			if ctx.Err() != nil || !check() {
				return nil, errDAVFTPSChanged
			}
			return rows, nil
		}
		fetchLive := func(ctx context.Context, rel []string, e davsource.SizedEntry, out io.Writer) error {
			if ctx.Err() != nil || !check() {
				return errDAVFTPSChanged
			}
			folder := append(slices.Clone(profile.Folder), rel...)
			err := davsource.StageNativeFolderChildVersion(ctx, selected.Collection, folder, e.Name, ca, reader, e.ETag, max(e.Size, 1), out, selected.PrivateLAN, selected.PrivateIP)
			if err != nil {
				return err
			}
			if ctx.Err() != nil || !check() {
				return errDAVFTPSChanged
			}
			return nil
		}
		rows, e := listLive(capture, nil)
		if e != nil {
			return e
		}
		for _, row := range rows {
			if !row.Directory {
				fileCount++
			}
		}
		share, e = ftpservice.NewDAVLiveResources(davFTPSServiceID, "snapshot-reader", listLive, fetchLive)
		if e != nil {
			return e
		}
		cancel()
	} else {
		fileCount, skipped, _, err = davsource.StageSnapshot(capture, &archive, profile.SourceID, strings.Join(profile.Folder, "/"), alive,
			func(ctx context.Context) ([]davsource.Entry, error) {
				return davsource.ListNativeFolderWithETags(ctx, selected.Collection, profile.Folder, ca, reader, selected.PrivateLAN, selected.PrivateIP)
			}, func(ctx context.Context, e davsource.Entry, limit int64, out io.Writer) error {
				return davsource.StageNativeFolderChildVersion(ctx, selected.Collection, profile.Folder, e.Name, ca, reader, e.ETag, limit, out, selected.PrivateLAN, selected.PrivateIP)
			})
		if err != nil {
			return err
		}
		if err = alive(); err != nil {
			return err
		}
		cancel()
		share, err = ftpservice.NewDAVSnapshotResources(davFTPSServiceID, "snapshot-reader", archive.Bytes())
		if err != nil {
			return err
		}
	}

	cfg := ftpservice.Config{ControlListen: profile.ControlListen, PassiveFirst: profile.PassiveFirst, PassiveLast: profile.PassiveLast,
		AllowedClients: []netip.Prefix{netip.PrefixFrom(peer, 32)}, ServiceID: davFTPSServiceID, MaxSessions: 4, ImplicitTLS: profile.TLSMode == "implicit"}
	start := ftpservice.Start
	if private {
		start = ftpservice.StartPrivate
	}
	service, err := start(parent, cfg, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{material}},
		davFTPSAuth{user: uHash, pass: pHash, peer: peer, check: check}, share)
	if err != nil {
		return err
	}
	defer service.Close(context.Background())
	if !check() {
		return errDAVFTPSChanged
	}
	summary.State, summary.Files, summary.SkippedDirectories = "listening", fileCount, skipped
	if err = emit(summary); err != nil {
		return err
	}
	pulse := time.NewTicker(500 * time.Millisecond)
	defer pulse.Stop()
	for {
		select {
		case <-parent.Done():
			return nil
		case <-service.Done():
			if parent.Err() != nil {
				return nil
			}
			return ftpservice.ErrUnavailable
		case <-pulse.C:
			if !check() {
				return errDAVFTPSChanged
			}
		}
	}
}

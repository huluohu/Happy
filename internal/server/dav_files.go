package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"strconv"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davFilesListPath = "/api/files/dav-source"
const davFilesBrowsePath = davFilesListPath + "/browse"
const davFilesQuotaPath = davFilesListPath + "/quota"
const davFilesDownloadPath = "/api/files/dav-source/download"

const davFilesSnapshotPath = davFilesListPath + "/snapshot"

const davSourceStamp = "X-Happy-DAV-Source"
const davSourceValidators = "X-Happy-DAV-Validators"

type davFilesSource struct {
	id                  string
	ctx                 context.Context
	cancel              context.CancelFunc
	endpoint            string
	ca                  *x509.Certificate
	credentials         *davsource.Credentials
	credentialDirectory *core.NativeDAVCredentialDirectory
	privateLAN          bool
	privateIP           string
	slot                chan struct{}
}

func makeDAVFilesSource(id, endpoint string, ca *x509.Certificate, credentials *davsource.Credentials, privateLAN bool, privateIP string) *davFilesSource {
	ctx, cancel := context.WithCancel(context.Background())
	return &davFilesSource{id: id, endpoint: endpoint, ca: ca, credentials: credentials, privateLAN: privateLAN, privateIP: privateIP, slot: make(chan struct{}, 1), ctx: ctx, cancel: cancel}
}

func (s *Server) installDAVFiles(cfg *davFilesSource) {
	// An authenticated catalog selection must keep using a valid private
	// slot throughout its lifetime. Do not cache its old password or
	// downgrade to an anonymous request if the operator revokes the slot.
	if cfg.id != "" && cfg.credentials != nil && s.davCredentialDirectory != nil {
		cfg.credentialDirectory = s.davCredentialDirectory
		cfg.credentials = nil
	}
	if old := s.davFiles.Swap(cfg); old != nil {
		old.cancel()
	}
}

func (cfg *davFilesSource) credentialsForRead() (*davsource.Credentials, error) {
	if cfg.credentialDirectory == nil {
		return cfg.credentials, nil
	}
	credential, err := cfg.credentialDirectory.Load(core.NativeDAVSelection{
		Version: 1, Collection: cfg.endpoint, CA: cfg.ca.Raw,
		PrivateLAN: cfg.privateLAN, PrivateIP: cfg.privateIP,
	})
	if err != nil || credential == nil {
		return nil, davsource.ErrAccessDenied
	}
	return credential, nil
}

// ConfigureDAVFiles is called only before the HTTP listener starts.
func (s *Server) ConfigureDAVFiles(endpoint string, ca *x509.Certificate, credentials *davsource.Credentials, privateLAN bool, pinned ...string) error {
	_, port, err := net.SplitHostPort(s.host)
	if err != nil || !s.requireTLS {
		return davsource.ErrInput
	}
	if err := davsource.ValidateNative(endpoint, ca, port, privateLAN, pinned...); err != nil {
		return err
	}
	var ip string
	if len(pinned) == 1 {
		ip = pinned[0]
	}
	s.installDAVFiles(makeDAVFilesSource("", endpoint, ca, credentials, privateLAN, ip))
	return nil
}

// ConfigureRegisteredDAVFiles reads the startup selection but does not attach
// the management registry or enable registration/switching over HTTP.
func (s *Server) ConfigureRegisteredDAVFiles(reg *core.NativeDAVRegistry, endpoint string, ca *x509.Certificate, credential *davsource.Credentials, lan bool, ip string) error {
	if reg == nil || ca == nil || !s.requireTLS {
		return davsource.ErrInput
	}
	catalog, _, err := reg.Catalog()
	if err != nil {
		return err
	}
	selected, ok := catalog.Source(catalog.Active)
	if !ok || selected.Collection != endpoint || selected.PrivateLAN != lan || selected.PrivateIP != ip || !bytes.Equal(selected.CA, ca.Raw) {
		return davsource.ErrInput
	}
	s.installDAVFiles(makeDAVFilesSource(catalog.Active, endpoint, ca, credential, lan, ip))
	return nil
}

func (s *Server) serveDAVFiles(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	cfg := s.davFiles.Load()
	if cfg == nil {
		fileServerProblem(w, 404, "dav_source_not_configured")
		return
	}
	stamps := r.Header.Values(davSourceStamp)
	if (r.URL.Path == davFilesSnapshotPath && len(stamps) != 1) || len(stamps) > 1 ||
		(len(stamps) == 1 && (cfg.id == "" || cfg.id != stamps[0])) {
		fileServerProblem(w, 409, "dav_source_changed")
		return
	}
	if r.URL.Path == davFilesListPath && (r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0) ||
		r.URL.Path != davFilesListPath && r.Method != http.MethodPost {
		fileServerProblem(w, 405, "files_method")
		return
	}
	select {
	case cfg.slot <- struct{}{}:
		defer func() { <-cfg.slot }()
	default:
		fileServerProblem(w, 429, "files_busy")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(access.Context(), cancel)
	defer stop()
	stopSource := context.AfterFunc(cfg.ctx, cancel)
	defer stopSource()
	sourceIsCurrent := func() bool {
		if s.davFiles.Load() != cfg || cfg.ctx.Err() != nil {
			fileServerProblem(w, 409, "dav_source_changed")
			return false
		}
		return true
	}
	if !sourceIsCurrent() {
		return
	}
	if cfg.id != "" {
		w.Header().Set(davSourceStamp, cfg.id)
	}
	alive := func() bool { return ctx.Err() == nil && access.Check() == nil }
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	credentialsForRequest := func() (*davsource.Credentials, bool) {
		credential, err := cfg.credentialsForRead()
		if !sourceIsCurrent() {
			return nil, false
		}
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return nil, false
		}
		if err != nil {
			davFilesProblem(w, err)
			return nil, false
		}
		return credential, true
	}
	credentialStillCurrent := func(used *davsource.Credentials) bool {
		if cfg.credentialDirectory == nil {
			return true
		}
		current, ok := credentialsForRequest()
		if !ok {
			return false
		}
		if !used.Matches(current) {
			davFilesProblem(w, davsource.ErrAccessDenied)
			return false
		}
		return true
	}
	if r.URL.Path == davFilesSnapshotPath {
		s.serveDAVSnapshot(ctx, w, r, cfg, alive)
		return
	}
	if r.URL.Path == davFilesQuotaPath {
		var in struct {
			Folder []string `json:"folder"`
		}
		if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"folder": true}) {
			return
		}
		credential, ok := credentialsForRequest()
		if !ok {
			return
		}
		quota, err := davsource.ReadNativeQuota(ctx, cfg.endpoint, in.Folder, cfg.ca, credential, cfg.privateLAN, cfg.privateIP)
		if !sourceIsCurrent() {
			return
		}
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		if err != nil {
			davFilesProblem(w, err)
			return
		}
		if !credentialStillCurrent(credential) {
			return
		}
		result := struct {
			Used      string `json:"usedBytes"`
			Available string `json:"availableBytes,omitempty"`
			State     string `json:"availableState,omitempty"`
		}{Used: strconv.FormatUint(quota.UsedBytes, 10), State: quota.AvailableState}
		if quota.AvailableBytes != nil {
			result.Available = strconv.FormatUint(*quota.AvailableBytes, 10)
		}
		fileServerJSON(w, 200, result)
		return
	}
	if r.URL.Path != davFilesDownloadPath {
		var in struct {
			Folder []string `json:"folder"`
		}
		if r.URL.Path == davFilesBrowsePath {
			if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"folder": true}) {
				return
			}
			if len(in.Folder) == 0 {
				davFilesProblem(w, davsource.ErrInput)
				return
			}
		}
		credential, ok := credentialsForRequest()
		if !ok {
			return
		}
		list := davsource.ListNativeFolder
		validators := r.Header.Values(davSourceValidators)
		if len(validators) != 0 {
			if len(validators) != 1 || validators[0] != "strong-etag" {
				davFilesProblem(w, davsource.ErrInput)
				return
			}
			list = davsource.ListNativeFolderWithETags
		}
		entries, err := list(ctx, cfg.endpoint, in.Folder, cfg.ca, credential, cfg.privateLAN, cfg.privateIP)
		if !sourceIsCurrent() {
			return
		}
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		if err != nil {
			davFilesProblem(w, err)
			return
		}
		if !credentialStillCurrent(credential) {
			return
		}
		fileServerJSON(w, 200, entries)
		return
	}
	var body struct {
		Name   string          `json:"name"`
		Folder []string        `json:"folder"`
		Match  json.RawMessage `json:"ifMatch"`
	}
	if !decodeDAVObject(w, r, &body, 8<<10, map[string]bool{"folder": true, "name": true, "ifMatch": true}) {
		return
	}
	var match string
	if body.Match != nil && (json.Unmarshal(body.Match, &match) != nil || !davsource.StrongETag(match)) {
		davFilesProblem(w, davsource.ErrInput)
		return
	}
	credential, ok := credentialsForRequest()
	if !ok {
		return
	}
	raw, err := davsource.ReadNativeFolderChildIfMatch(ctx, cfg.endpoint, body.Folder, body.Name, cfg.ca, credential, match, cfg.privateLAN, cfg.privateIP)
	if !sourceIsCurrent() {
		return
	}
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	if err != nil {
		davFilesProblem(w, err)
		return
	}
	if !credentialStillCurrent(credential) {
		return
	}
	if match != "" {
		w.Header().Set("ETag", match)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": body.Name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func davFilesProblem(w http.ResponseWriter, err error) {
	switch err {
	case davsource.ErrInput:
		fileServerProblem(w, 400, "dav_source_input")
	case davsource.ErrAccessDenied:
		fileServerProblem(w, http.StatusFailedDependency, "dav_source_access_denied")
	case davsource.ErrRevisionChanged:
		fileServerProblem(w, http.StatusPreconditionFailed, "dav_source_revision_changed")
	case davsource.ErrSize:
		fileServerProblem(w, 413, "dav_source_size")
	case davsource.ErrQuotaUnavailable:
		fileServerProblem(w, http.StatusUnprocessableEntity, "dav_source_quota_unavailable")
	case davsource.ErrResponse:
		fileServerProblem(w, 502, "dav_source_response")
	default:
		fileServerProblem(w, 503, "dav_source_unavailable")
	}
}

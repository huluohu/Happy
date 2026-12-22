package server

import (
	"context"
	"errors"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const regionalPrefix = "/api/cloud-storage/"

type regionalStorageProvider interface {
	Status(string) cloudstorage.BrowserStatus
	Begin(string) (cloudstorage.BrowserStart, error)
	Complete(context.Context, string, string, string) error
	List(context.Context, string) (cloudstorage.Catalog, error)
	Download(context.Context, string, string) (cloudstorage.Download, error)
	Disconnect(string)
}

// ConfigureRegionalStorage is called before the management listener serves.
// App secrets stay on the local server. No network calls are made at startup.
func (s *Server) ConfigureRegionalStorage(provider, id, secret, folder string, audited ...http.RoundTripper) error {
	if !s.requireTLS {
		return cloudstorage.ErrInvalid
	}
	cb := s.origin + regionalPrefix + provider + "/oauth/callback"
	var c *cloudstorage.BrowserConnection
	var e error
	switch provider {
	case "google":
		c, e = cloudstorage.NewGoogleBrowser(id, secret, cb, folder, audited...)
	case "dropbox":
		c, e = cloudstorage.NewDropboxBrowser(id, secret, cb, folder, audited...)
	case "baidu":
		c, e = cloudstorage.NewBaiduBrowser(id, secret, cb, folder, audited...)
	default:
		return cloudstorage.ErrInvalid
	}
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[provider] = c
	return nil
}

type regionalAlipanQRProvider interface {
	BeginAlipanQR(context.Context, string) (cloudstorage.BrowserStart, error)
	PollAlipanQR(context.Context, string, string) (string, error)
}

type regionalBaiduDirectoryProvider interface {
	FinishDirectoryReview(context.Context, string, string) error
	CancelDirectoryReview(string, string) error
}

func (s *Server) ConfigureRegionalBaiduDirectory(id, secret, folder, callback string, transport ...http.RoundTripper) error {
	return s.configureRegionalBaiduDirectory(id, secret, folder, callback, "", transport...)
}

func (s *Server) ConfigureRegionalBaiduRelayedDirectory(id, secret, folder, callback, relayDir string, transport ...http.RoundTripper) error {
	if relayDir == "" {
		return cloudstorage.ErrInvalid
	}
	return s.configureRegionalBaiduDirectory(id, secret, folder, callback, relayDir, transport...)
}

func (s *Server) configureRegionalBaiduDirectory(id, secret, folder, callback, relayDir string, transport ...http.RoundTripper) error {
	u, e := url.Parse(s.origin)
	cb, cbErr := url.Parse(callback)
	if e != nil || cbErr != nil || !s.requireTLS || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") || u.Port() == cb.Port() ||
		s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	var c *cloudstorage.BrowserConnection
	if relayDir == "" {
		c, e = cloudstorage.NewBaiduDirectoryBrowser(id, secret, callback, folder, transport...)
	} else {
		c, e = cloudstorage.NewBaiduRelayedDirectoryBrowser(id, secret, callback, folder, relayDir, transport...)
	}
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["baidu"] = c
	return nil
}

type regionalArchiveProvider interface {
	Export(context.Context, string, []cloudstorage.Entry) (cloudstorage.BrowserArchive, error)
}

type regionalGoogleDocumentSource interface {
	GoogleDocument(context.Context, string, string, string, string, string) (cloudstorage.Download, error)
}

type regionalPickerProvider interface {
	PickerTicket(string, string) (cloudstorage.GooglePickerInitialization, error)
	PickerApply(context.Context, string, string, []string) error
}

func (s *Server) ConfigureRegionalGooglePicker(id, secret, folder, project, apiKey string, audited ...http.RoundTripper) error {
	if !s.requireTLS {
		return cloudstorage.ErrInvalid
	}
	c, e := cloudstorage.NewGooglePickerBrowser(id, secret, s.origin+regionalPrefix+"google/oauth/callback", folder, project, apiKey, audited...)
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["google"] = c
	return nil
}

func (s *Server) regionalStorageRoute(w http.ResponseWriter, r *http.Request) {
	if !s.requireTLS || r.TLS == nil {
		problem(w, 403, "tls_required")
		return
	}
	if r.URL.RawPath != "" || r.URL.ForceQuery {
		problem(w, 400, "invalid_input")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, regionalPrefix)
	if (name == "115-open/oauth/callback" && s.regionalStorage[cloudstorage.Official115Provider] == nil) ||
		(name == "alipan-open/oauth/callback" && s.regionalStorage[cloudstorage.OfficialAlipanProvider] == nil) {
		// The managed QR flow has no public redirect callback route.
		problem(w, http.StatusNotFound, "not_found")
		return
	}
	if r.URL.Path == "/cloud-storage" || r.URL.Path == "/cloud-storage/google-picker" || name == "locales.js" || name == "picker.js" || name == "workspace.js" || name == "workspace.css" || name == "callback.js" || name == "google/oauth/callback" || (name == "115-open/oauth/callback" && s.regionalStorage[cloudstorage.Official115Provider] != nil) || (name == "115-reference/oauth/callback" && s.regionalStorage[cloudstorage.Reference115Provider] != nil) || (name == "alipan-open/oauth/callback" && s.regionalStorage[cloudstorage.OfficialAlipanProvider] != nil) || (name == "alipan-reference/oauth/callback" && s.regionalStorage["alipan-reference"] != nil) || name == "baidu/oauth/callback" || name == "dropbox/oauth/callback" || name == "dropbox/write/oauth/callback" {
		serveRegionalStorageAsset(w, r, name)
		return
	}
	p, ok := s.authenticate(r)
	if !ok || len(r.Header.Values("X-Happy-Session")) != 1 || !s.trackedSessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	if status := s.runningBuildAuthority(r, p); status != 200 {
		problem(w, status, "cloud_storage_owner_required")
		return
	}
	if r.URL.RawQuery != "" {
		problem(w, 400, "invalid_input")
		return
	}
	provider, action, ok := strings.Cut(name, "/")
	if !ok || (provider != "google" && provider != "baidu" && provider != "dropbox" && provider != "alipan-reference" && provider != cloudstorage.OfficialAlipanProvider && provider != cloudstorage.Reference115Provider && provider != cloudstorage.Official115Provider && provider != cloudstorage.QuarkOwnedProvider) {
		problem(w, 404, "not_found")
		return
	}
	if provider == cloudstorage.Official115Provider && (action == "setup/status" || action == "setup/device") {
		s.official115Setup(w, r, p, action)
		return
	}
	if provider == cloudstorage.OfficialAlipanProvider && (action == "setup/status" || action == "setup/device") {
		s.officialAlipanSetup(w, r, p, action)
		return
	}
	c := s.regionalProvider(provider)
	var installed *managedBaiduSelection
	containerSync := false
	if provider == "baidu" {
		installed = s.managedBaidu
		if slot := s.containerBaidu; slot != nil && c == nil && installed == nil {
			switch action {
			case "setup/container/reset":
				slot.reset(w, r, p)
				return
			case "setup/container/prepare", "setup/container/confirm", "setup/container/cancel",
				"setup/container/sync/prepare", "setup/container/sync/confirm":
				s.mu.Lock()
				defer s.mu.Unlock()
				if !s.accountSessionLocked(r, p) {
					problem(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				slot.enrollment(w, r, p, action)
				return
			}
			if live := slot.get(p.Session); live != nil {
				c, installed = live.provider, live.selection
				containerSync = live.access == baiduContainerSync
			}
		}
		if installed != nil && !managedBaiduRoute(action) && !(containerSync && managedBaiduContainerSyncRoute(action)) {
			problem(w, http.StatusNotFound, "cloud_storage_unavailable")
			return
		}
	}
	if provider == "baidu" && action == "setup/mode" {
		s.regionalBaiduSetMode(w, r, p, c)
		return
	}
	if provider == "baidu" && action == "setup/status" {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			problem(w, http.StatusMethodNotAllowed, "method")
			return
		}
		if len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		setup := cloudstorage.BaiduSetup{Mode: "not-configured", WriteCustody: "not-applicable", Consent: "not-applicable"}
		if v, ok := c.(*cloudstorage.BrowserConnection); ok {
			setup = v.BaiduSetupStatus(p.Session)
		}
		write(w, http.StatusOK, setup)
		return
	}
	if action == "status" {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			problem(w, 405, "method")
			return
		}
		if provider == cloudstorage.Official115Provider && s.writeOfficial115SetupMarker(w, c, p.Session) {
			return
		}
		if provider == cloudstorage.OfficialAlipanProvider && s.writeOfficialAlipanSetupMarker(w, c, p.Session) {
			return
		}
		if c == nil {
			if provider == "baidu" && s.containerBaidu != nil && installed == nil {
				write(w, http.StatusOK, struct {
					cloudstorage.BrowserStatus
					ContainerEnrollment bool `json:"baiduContainerEnrollment"`
					ContainerSync       bool `json:"baiduContainerSyncEnrollment,omitempty"`
				}{ContainerEnrollment: true, ContainerSync: s.containerBaidu.syncEnrollment})
				return
			}
			write(w, 200, cloudstorage.BrowserStatus{})
			return
		}
		writeRegionalBaiduSelectionStatus(w, c, p.Session, installed)
		return
	}
	if c == nil {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if provider == cloudstorage.OfficialAlipanProvider {
		switch action {
		case "schedule/status", "schedule/start", "schedule/stop", "schedule/check-import":
			s.storageScheduleRoute(w, r, p, provider)
			return
		case "list", "begin", "complete", "download", "download-pinned", "disconnect", "import", "import-reviewed", "import-target", "import-observe", "qr/poll", "qr/cancel":
		default:
			problem(w, 404, "not_found")
			return
		}
	}
	if provider == cloudstorage.QuarkOwnedProvider {
		if action == "pair-schedule/status" || action == "pair-schedule/start" || action == "pair-schedule/stop" {
			if !c.Status(p.Session).QuarkOwnedWrite {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			s.storageScheduleRoute(w, r, p, quarkPairSchedule)
			return
		}
		if action == "pair/preview" || action == "pair/commit" {
			up, ok := c.(*cloudstorage.QuarkOwnedBrowser)
			st := c.Status(p.Session)
			if !ok || !st.QuarkOwnedWrite || !st.Connected {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			if r.Method != http.MethodPost {
				problem(w, 405, "method")
				return
			}
			s.regionalDirectoryPair(w, r, p, st, action == "pair/commit", false, up.QuarkOwnedPair)
			return
		}
		if action == "upload-schedule/status" || action == "upload-schedule/start" || action == "upload-schedule/stop" {
			if !c.Status(p.Session).QuarkOwnedWrite {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			s.storageScheduleRoute(w, r, p, quarkUploadSchedule)
			return
		}
		if action == "write/preview" || action == "write/commit" || action == "write/check" {
			if r.Method != http.MethodPost {
				problem(w, 405, "method")
				return
			}
			s.regionalQuarkUpload(w, r, p, c, action)
			return
		}
		if action == "schedule/status" || action == "schedule/start" || action == "schedule/stop" {
			s.storageScheduleRoute(w, r, p, provider)
			return
		}
		switch action {
		case "begin", "list", "download", "disconnect", "import":
		default:
			problem(w, 404, "not_found")
			return
		}
	}
	if provider == "baidu" && (action == "schedule/status" || action == "schedule/start" || action == "schedule/stop") {
		if !c.Status(p.Session).Directory {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, "baidu")
		return
	}
	if (provider == "baidu" || provider == cloudstorage.Reference115Provider || provider == "alipan-reference") && (action == "pair-preset" || action == "pair-preset/save" || action == "pair-preset/forget") {
		operation := "read"
		if action != "pair-preset" {
			operation = strings.TrimPrefix(action, "pair-preset/")
		}
		kind := core.PairPresetBaidu
		if provider == cloudstorage.Reference115Provider {
			kind = core.PairPresetReference115
		} else if provider == "alipan-reference" {
			kind = core.PairPresetAlipan
		}
		s.regionalStoragePreset(w, r, p, c, operation, kind)
		return
	}
	if provider == "baidu" && (action == "pair-schedule/local-status" || action == "pair-schedule/local-stop") {
		s.baiduPairLocalControl(w, r, p, action == "pair-schedule/local-stop")
		return
	}
	if provider == "baidu" && (action == "pair-schedule/review" || action == "pair-schedule/status" || action == "pair-schedule/start" || action == "pair-schedule/stop") {
		st := c.Status(p.Session)
		if !st.Directory || !st.BaiduScheduleUpload {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, baiduPairSchedule)
		return
	}
	if provider == "baidu" && (action == "upload-schedule/review" || action == "upload-schedule/status" || action == "upload-schedule/start" || action == "upload-schedule/stop") {
		st := c.Status(p.Session)
		if !st.Directory || !st.BaiduScheduleUpload {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, baiduUploadSchedule)
		return
	}
	if provider == cloudstorage.Reference115Provider && (action == "write/preview" || action == "write/commit" || action == "write/check") {
		if r.Method != http.MethodPost {
			problem(w, 405, "method")
			return
		}
		s.reference115Upload(w, r, p, c, action)
		return
	}
	if provider == cloudstorage.Reference115Provider && (action == "pair/preview" || action == "pair/commit") {
		if r.Method != http.MethodPost {
			problem(w, 405, "method")
			return
		}
		s.regionalReference115Pair(w, r, p, c, action == "pair/commit")
		return
	}
	if provider == cloudstorage.Reference115Provider && (action == "pair-schedule/status" || action == "pair-schedule/start" || action == "pair-schedule/stop") {
		if !c.Status(p.Session).Reference115Write {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, reference115PairSchedule)
		return
	}
	if provider == cloudstorage.Reference115Provider && (action == "upload-schedule/status" || action == "upload-schedule/start" || action == "upload-schedule/stop") {
		if !c.Status(p.Session).Reference115Write {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, reference115UploadSchedule)
		return
	}
	if provider == cloudstorage.Reference115Provider && action != "list" && action != "begin" && action != "complete" && action != "download" && action != "disconnect" && action != "import" {
		problem(w, 404, "not_found")
		return
	}
	if provider == "alipan-reference" {
		switch action {
		case "list", "begin", "complete", "download", "disconnect", "import", "folder/list", "qr/poll", "write/preview", "write/commit", "write/check", "pair/preview", "pair/commit", "pair-schedule/status", "pair-schedule/start", "pair-schedule/stop", "pair-schedule/check",
			"upload-schedule/status", "upload-schedule/start", "upload-schedule/stop", "upload-schedule/check":
		default:
			problem(w, 404, "not_found")
			return
		}
	}
	if provider == "alipan-reference" && (action == "pair-schedule/status" || action == "pair-schedule/start" || action == "pair-schedule/stop" || action == "pair-schedule/check") {
		if !c.Status(p.Session).AlipanWrite {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, alipanPairSchedule)
		return
	}
	if provider == "alipan-reference" && (action == "upload-schedule/status" || action == "upload-schedule/start" || action == "upload-schedule/stop" || action == "upload-schedule/check") {
		if !c.Status(p.Session).AlipanWrite {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		s.storageScheduleRoute(w, r, p, alipanUploadSchedule)
		return
	}
	if provider == cloudstorage.Official115Provider && (action == "schedule/status" || action == "schedule/start" || action == "schedule/stop" || action == "schedule/check-import") {
		s.storageScheduleRoute(w, r, p, cloudstorage.Official115Provider)
		return
	}
	if action == "list" {
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			problem(w, 405, "method")
			return
		}
		if provider == cloudstorage.OfficialAlipanProvider {
			s.regionalAlipanList(w, r, p, c)
			return
		}
		grant, ok := regionalBaiduDirectoryGrant(w, r, provider)
		if !ok {
			return
		}
		var cat cloudstorage.Catalog
		var e error
		if grant == "" {
			cat, e = c.List(r.Context(), p.Session)
		} else if client, ok := c.(*cloudstorage.BrowserConnection); ok {
			cat, e = client.ListBaiduDirectoryReviewed(r.Context(), p.Session, grant)
		} else {
			problem(w, http.StatusNotFound, "cloud_storage_unavailable")
			return
		}
		if !s.regionalAfterBaiduDirectoryRead(w, r, p, c, grant, e) {
			return
		}
		write(w, 200, cat)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if provider == "alipan-reference" && (action == "pair/preview" || action == "pair/commit") {
		s.regionalAlipanPair(w, r, p, c, action == "pair/commit")
		return
	}
	if provider == "alipan-reference" && (action == "write/preview" || action == "write/commit" || action == "write/check") {
		s.regionalAlipanUpload(w, r, p, c, action)
		return
	}
	if provider == "dropbox" && (action == "write/begin" || action == "write/complete" || action == "fill/preview" || action == "fill/commit" || action == "fill/cancel") {
		s.regionalDropboxFill(w, r, p, action, c)
		return
	}
	if (provider == "baidu" || provider == "google" || provider == "dropbox") && (action == "batch/preview" || action == "batch/commit") {
		s.regionalCloudBatch(w, r, p, provider, c, action == "batch/commit")
		return
	}
	if provider == "baidu" && (action == "pair/preview" || action == "pair/commit") {
		s.regionalBaiduPair(w, r, p, c, action == "pair/commit")
		return
	}
	if provider == "baidu" && (action == "fill/preview" || action == "fill/commit") {
		s.regionalBaiduFill(w, r, p, c, action == "fill/commit")
		return
	}
	if provider == "baidu" && (action == "pair-schedule/history" || action == "pair-schedule/compare-current") {
		s.baiduSavedPairHistory(w, r, p, c, action == "pair-schedule/compare-current")
		return
	}
	if provider == "baidu" && action == "verify-timed-upload-original" {
		s.verifyBaiduTimedUploadOriginal(w, r, p, c)
		return
	}
	if provider == "baidu" && (action == "verify-file" || action == "verify-files" || action == "verify-pair-receipt" || action == "verify-upload-receipt") {
		s.regionalBaiduVerifyFiles(w, r, p, c, action)
		return
	}
	if provider == "baidu" && action == "compare" {
		s.regionalBaiduCompare(w, r, p, c)
		return
	}
	if provider == "google" && (action == "upload/preview" || action == "upload/commit" || action == "upload/check") {
		s.regionalGoogleUpload(w, r, p, c, action)
		return
	}
	if provider == "baidu" && (action == "device-batch/preview" || action == "device-batch/commit") {
		s.regionalBaiduDeviceBatch(w, r, p, c, action == "device-batch/commit")
		return
	}
	if provider == "baidu" && (action == "upload/preview" || action == "upload/commit") {
		s.regionalBaiduUpload(w, r, p, c, action == "upload/commit")
		return
	}
	if provider == cloudstorage.Official115Provider && (action == "import-target" || action == "import-reviewed") {
		s.reviewed115Import(w, r, p, c, action == "import-target")
		return
	}
	if provider == cloudstorage.Official115Provider && action == "import-observe" {
		s.observe115Import(w, r, p, c)
		return
	}
	if provider == cloudstorage.OfficialAlipanProvider && action == "import-observe" {
		s.alipanObserveLocal(w, r, p, c)
		return
	}
	if provider == cloudstorage.OfficialAlipanProvider && action == "import-target" {
		s.alipanTargetPreview(w, r, p, c)
		return
	}
	if (provider == "baidu" || provider == cloudstorage.OfficialAlipanProvider) && action == "import-reviewed" {
		s.regionalSingleImport(w, r, p, provider, c)
		return
	}
	// The old 115 request cannot carry either original review. Never
	// implicitly authorize a fresh grant or library for it.
	if provider == cloudstorage.Official115Provider && action == "import" {
		problem(w, 412, "official115_import_changed")
		return
	}
	if (provider == "baidu" || provider == "alipan-reference" || provider == cloudstorage.OfficialAlipanProvider || provider == cloudstorage.Reference115Provider || provider == cloudstorage.QuarkOwnedProvider) && action == "import" {
		s.regionalSingleImport(w, r, p, provider, c)
		return
	}
	// ServeHTTP already requires exactly one matching Origin for HTTPS POST.
	switch action {
	case "folder/list":
		type folderBrowse interface {
			ListAlipanFolder(context.Context, string, string) (cloudstorage.AlipanFolderPage, error)
		}
		browse, ok := c.(folderBrowse)
		if provider != "alipan-reference" || !ok || !c.Status(p.Session).AlipanQR {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var in struct {
			Handle string `json:"handle"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		page, err := browse.ListAlipanFolder(r.Context(), p.Session, in.Handle)
		if s.regionalAfterProvider(w, r, p, err) {
			write(w, 200, page)
		}
	case "device/poll":
		q, ok := c.(regionalOfficial115Device)
		if provider != cloudstorage.Official115Provider || !ok || !c.Status(p.Session).Official115Device {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			Handle string `json:"handle"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		state, err := q.PollOfficial115Device(r.Context(), p.Session, in.Handle)
		if s.regionalAfterProvider(w, r, p, err) {
			write(w, 200, map[string]string{"state": state})
		} else if state == "connected" {
			c.Disconnect(p.Session)
		}
	case "qr/cancel":
		q, ok := c.(*cloudstorage.BrowserConnection)
		if provider != cloudstorage.OfficialAlipanProvider || !ok || !c.Status(p.Session).OfficialAlipanQR {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			Handle string `json:"handle"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if r.Context().Err() != nil || !q.CancelOfficialAlipanQR(p.Session, in.Handle) {
			problem(w, 412, "alipan_review_changed")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "qr/poll":
		q, ok := c.(regionalAlipanQRProvider)
		if provider == cloudstorage.OfficialAlipanProvider && ok && c.Status(p.Session).OfficialAlipanQR {
			w.Header().Set("Cache-Control", "no-store")
			var in struct {
				Handle string `json:"handle"`
			}
			if !decodeFrontendTLS(w, r, &in) {
				return
			}
			state, err := q.PollAlipanQR(r.Context(), p.Session, in.Handle)
			if s.regionalAfterProvider(w, r, p, err) {
				write(w, 200, map[string]string{"state": state})
			} else if state == "LoginSuccess" {
				c.Disconnect(p.Session)
			}
			return
		}
		if provider != "alipan-reference" || !ok || !c.Status(p.Session).AlipanQR {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var in struct {
			Handle string `json:"handle"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		state, e := q.PollAlipanQR(r.Context(), p.Session, in.Handle)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, map[string]string{"state": state})
		} else if state == "LoginSuccess" {
			c.Disconnect(p.Session)
		}
	case "directory/begin-reviewed":
		profile, ok := c.(*cloudstorage.BrowserConnection)
		if provider != "baidu" || !ok || !c.Status(p.Session).Directory {
			problem(w, http.StatusNotFound, "cloud_storage_unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			Folder             string  `json:"folder"`
			Callback           string  `json:"callback"`
			AppID              *string `json:"appId"`
			InstalledSelection *string `json:"installedSelection"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if status := s.runningBuildAuthority(r, p); status != http.StatusOK {
			problem(w, status, "cloud_storage_owner_required")
			return
		}
		if installed == nil && in.InstalledSelection != nil {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		appMatches := in.AppID == nil || profile.MatchesBaiduDirectoryApp(*in.AppID)
		if r.Context().Err() != nil || !appMatches || !profile.MatchesBaiduDirectorySetup(in.Folder, in.Callback) {
			problem(w, http.StatusPreconditionFailed, "baidu_setup_profile_changed")
			return
		}
		var start cloudstorage.BrowserStart
		var err error
		if installed == nil {
			start, err = profile.Begin(p.Session)
		} else {
			status := http.StatusOK
			start, err, status = installed.begin(s, r, p, profile, in.InstalledSelection)
			if status != http.StatusOK {
				code := "cloud_storage_owner_required"
				if status == http.StatusPreconditionFailed {
					code = "baidu_setup_profile_changed"
				}
				problem(w, status, code)
				return
			}
		}
		if !s.regionalAfterProvider(w, r, p, err) {
			if err == nil {
				_ = profile.CancelDirectoryReview(p.Session, start.BaiduDirectoryReview)
			}
			return
		}
		write(w, http.StatusOK, start)
	case "directory/finish", "directory/cancel":
		profile, ok := c.(regionalBaiduDirectoryProvider)
		if provider != "baidu" || !ok || !c.Status(p.Session).Directory {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var input struct {
			Review string `json:"review"`
		}
		if !decodeFrontendTLS(w, r, &input) {
			return
		}
		if status := s.runningBuildAuthority(r, p); status != http.StatusOK {
			problem(w, status, "cloud_storage_owner_required")
			return
		}
		var e error
		if action == "directory/cancel" {
			e = profile.CancelDirectoryReview(p.Session, input.Review)
		} else {
			e = profile.FinishDirectoryReview(r.Context(), p.Session, input.Review)
		}
		if s.regionalAfterProvider(w, r, p, e) {
			writeRegionalBaiduSelectionStatus(w, c, p.Session, installed)
		}
	case "begin", "disconnect":
		if provider == cloudstorage.OfficialAlipanProvider && action == "disconnect" {
			var review cloudstorage.AlipanImportReview
			if !decodeFrontendTLS(w, r, &review) {
				return
			}
			if status := s.runningBuildAuthority(r, p); status != 200 {
				problem(w, status, "cloud_storage_owner_required")
				return
			}
			profile, ok := c.(*cloudstorage.BrowserConnection)
			if !ok || r.Context().Err() != nil || !profile.DisconnectOfficialAlipanReviewed(p.Session, review) {
				problem(w, http.StatusPreconditionFailed, "alipan_disconnect_review_changed")
				return
			}
			if !s.drainOfficialAlipanInbound(r.Context(), p, review.Revision) {
				problem(w, 409, "cloud_storage_busy")
				return
			}
			write(w, 200, map[string]bool{"disconnected": true})
			return
		}
		if provider == cloudstorage.Official115Provider && action == "disconnect" {
			s.disconnectOfficial115(w, r, p, c)
			return
		}
		if provider == "baidu" && action == "disconnect" {
			var in struct {
				Revision string `json:"revision"`
			}
			if !decodeFrontendTLS(w, r, &in) {
				return
			}
			if status := s.runningBuildAuthority(r, p); status != 200 {
				problem(w, status, "cloud_storage_owner_required")
				return
			}
			profile, ok := c.(interface{ DisconnectBaiduReviewed(string, string) bool })
			if !ok || len(in.Revision) != 64 || r.Context().Err() != nil {
				problem(w, 409, "baidu_disconnect_review_required")
				return
			}
			revoked, drained := s.disconnectBaiduSchedule(r.Context(), p, func() bool {
				return profile.DisconnectBaiduReviewed(p.Session, in.Revision)
			})
			if !revoked {
				problem(w, 409, "baidu_disconnect_review_required")
			} else if !drained {
				problem(w, 409, "baidu_disconnect_draining")
			} else {
				write(w, 200, map[string]bool{"disconnected": true})
			}
			return
		}
		var in struct{}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if action == "disconnect" {
			c.Disconnect(p.Session)
			if provider == cloudstorage.QuarkOwnedProvider && (!s.stopStorageSchedule(r.Context(), p.Session, provider) || !s.stopStorageSchedule(r.Context(), p.Session, quarkUploadSchedule) || !s.stopStorageSchedule(r.Context(), p.Session, quarkPairSchedule)) {
				problem(w, 409, "cloud_storage_busy")
				return
			}
			if provider == "alipan-reference" && (!s.stopStorageSchedule(r.Context(), p.Session, alipanPairSchedule) || !s.stopStorageSchedule(r.Context(), p.Session, alipanUploadSchedule)) {
				problem(w, 409, "cloud_storage_busy")
				return
			}
			if provider == cloudstorage.Reference115Provider && (!s.stopStorageSchedule(r.Context(), p.Session, reference115PairSchedule) || !s.stopStorageSchedule(r.Context(), p.Session, reference115UploadSchedule)) {
				problem(w, 409, "cloud_storage_busy")
				return
			}
			write(w, 200, map[string]bool{"disconnected": true})
			return
		}
		if provider == cloudstorage.OfficialAlipanProvider {
			w.Header().Set("Cache-Control", "no-store")
		}
		var start cloudstorage.BrowserStart
		var e error
		if device, ok := c.(regionalOfficial115Device); provider == cloudstorage.Official115Provider && ok && c.Status(p.Session).Official115Device {
			w.Header().Set("Cache-Control", "no-store")
			start, e = device.BeginOfficial115Device(r.Context(), p.Session)
		} else if qr, ok := c.(regionalAlipanQRProvider); ok &&
			((provider == "alipan-reference" && c.Status(p.Session).AlipanQR) ||
				(provider == cloudstorage.OfficialAlipanProvider && c.Status(p.Session).OfficialAlipanQR)) {
			start, e = qr.BeginAlipanQR(r.Context(), p.Session)
		} else {
			start, e = c.Begin(p.Session)
		}
		if !s.regionalAfterProvider(w, r, p, e) {
			if e == nil {
				c.Disconnect(p.Session)
			}
			return
		}
		write(w, 200, start)
	case "complete":
		var in struct {
			State string `json:"state"`
			Code  string `json:"code"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		e := c.Complete(r.Context(), p.Session, in.State, in.Code)
		if !s.regionalAfterProvider(w, r, p, e) {
			if e == nil {
				c.Disconnect(p.Session)
			}
			return
		}
		write(w, 200, c.Status(p.Session))
	case "picker-ticket", "picker-apply":
		picker, ok := c.(regionalPickerProvider)
		if !ok || provider != "google" {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		if action == "picker-ticket" {
			var in struct {
				Mode string `json:"mode"`
			}
			if !decodeFrontendTLS(w, r, &in) {
				return
			}
			out, e := picker.PickerTicket(p.Session, in.Mode)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, out)
			}
			return
		}
		var in struct {
			Ticket string   `json:"ticket"`
			Items  []string `json:"items"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		e := picker.PickerApply(r.Context(), p.Session, in.Ticket, in.Items)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, c.Status(p.Session))
		}
	case "export":
		export, supports := c.(regionalArchiveProvider)
		if !supports {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var in struct {
			Selected []cloudstorage.Entry `json:"selected"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		grant, ok := regionalBaiduDirectoryGrant(w, r, provider)
		if !ok {
			return
		}
		var archive cloudstorage.BrowserArchive
		var err error
		if grant == "" {
			archive, err = export.Export(r.Context(), p.Session, in.Selected)
		} else if client, ok := c.(*cloudstorage.BrowserConnection); ok {
			archive, err = client.ExportBaiduDirectoryReviewed(r.Context(), p.Session, grant, in.Selected)
		} else {
			problem(w, http.StatusNotFound, "cloud_storage_unavailable")
			return
		}
		defer clear(archive.Data)
		if !s.regionalAfterBaiduDirectoryRead(w, r, p, c, grant, err) {
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "Happy-" + provider + "-export.zip"}))
		w.Header().Set("Content-Length", strconv.Itoa(len(archive.Data)))
		w.Header().Set("X-Happy-SHA256", archive.SHA256)
		_, _ = w.Write(archive.Data)
	case "document-download":
		doc, supports := c.(regionalGoogleDocumentSource)
		if provider != "google" || !supports {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var in struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Version   string `json:"version"`
			Extension string `json:"extension"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		file, e := doc.GoogleDocument(r.Context(), p.Session, in.ID, in.Name, in.Version, in.Extension)
		defer clear(file.Data)
		if !s.regionalAfterProvider(w, r, p, e) {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file.Entry.Name}))
		w.Header().Set("Content-Length", strconv.Itoa(len(file.Data)))
		w.Header().Set("X-Happy-SHA256", file.SHA256)
		_, _ = w.Write(file.Data)
	case "download-reviewed", "download-pinned":
		// This route never accepts the legacy ID-only download contract.
		if provider != cloudstorage.Official115Provider && !(provider == cloudstorage.OfficialAlipanProvider && action == "download-pinned") {
			problem(w, 404, "not_found")
			return
		}
		type selection struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Kind    string `json:"kind"`
			Version string `json:"version"`
			Bytes   *int64 `json:"bytes"`
		}
		var selected selection
		var folder, revision string
		if action == "download-pinned" {
			var in struct {
				Folder       string    `json:"folder"`
				ReadRevision string    `json:"readRevision"`
				Selected     selection `json:"selected"`
			}
			if !decodeFrontendTLS(w, r, &in) {
				return
			}
			selected, folder, revision = in.Selected, in.Folder, in.ReadRevision
		} else if !decodeFrontendTLS(w, r, &selected) {
			return
		}
		if selected.ID == "" || selected.Name == "" || selected.Kind != cloudstorage.KindBinary || selected.Version == "" || selected.Bytes == nil || *selected.Bytes < 0 || *selected.Bytes > 16<<20 {
			problem(w, 400, "invalid_input")
			return
		}
		downloader, ok := c.(*cloudstorage.BrowserConnection)
		if !ok {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		ctx := r.Context()
		if provider == cloudstorage.OfficialAlipanProvider {
			pin, err := downloader.BindAlipanImport(p.Session, cloudstorage.AlipanImportReview{Folder: folder, Revision: revision})
			if err != nil {
				s.regionalAfterProvider(w, r, p, err)
				return
			}
			file, err := pin.Download(ctx, cloudstorage.Entry{ID: selected.ID, Name: selected.Name, Kind: selected.Kind, Version: selected.Version, Bytes: *selected.Bytes})
			defer clear(file.Data)
			if !s.regionalAfterProvider(w, r, p, err) {
				return
			}
			if !pin.Active() || ctx.Err() != nil {
				problem(w, http.StatusConflict, "cloud_storage_operation_refused")
				return
			}
			writeAlipanAttachment(w, file)
			return
		}
		var pinned *cloudstorage.Official115ScheduledRead
		if action == "download-pinned" {
			// Reuse the original lease guard, without creating a schedule. The
			// ordinary selection reader retains its two catalog passes, deadline,
			// signed-link and body checks. Never retry on a replacement connection.
			var err error
			pinned, err = downloader.BindOfficial115ScheduledRead(p.Session, folder, revision)
			if err != nil {
				s.regionalAfterProvider(w, r, p, err)
				return
			}
			ctx = pinned.Guard(ctx, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
		}
		file, e := downloader.DownloadOfficial115Selection(ctx, p.Session, cloudstorage.Entry{ID: selected.ID, Name: selected.Name, Kind: selected.Kind, Version: selected.Version, Bytes: *selected.Bytes})
		defer clear(file.Data)
		if !s.regionalAfterProvider(w, r, p, e) {
			return
		}
		if pinned != nil && !pinned.Active() {
			problem(w, http.StatusConflict, "cloud_storage_operation_refused")
			return
		}
		w.Header().Set("X-Happy-115-ID", file.Entry.ID)
		w.Header().Set("X-Happy-115-Version", file.Entry.Version)
		w.Header().Set("X-Happy-115-Name", url.PathEscape(file.Entry.Name))
		writeRegionalAttachment(w, file)
	case "download":
		if provider == cloudstorage.OfficialAlipanProvider {
			var reviewed struct {
				ID      string `json:"id"`
				Name    string `json:"name"`
				Kind    string `json:"kind"`
				Version string `json:"version"`
				Bytes   *int64 `json:"bytes"`
			}
			if !decodeFrontendTLS(w, r, &reviewed) {
				return
			}
			if reviewed.ID == "" || reviewed.Name == "" || reviewed.Kind != cloudstorage.KindBinary || reviewed.Bytes == nil || reviewed.Version == "" {
				problem(w, 400, "invalid_input")
				return
			}
			client, ok := c.(*cloudstorage.BrowserConnection)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			selected := cloudstorage.Entry{ID: reviewed.ID, Name: reviewed.Name, Kind: reviewed.Kind, Bytes: *reviewed.Bytes, Version: reviewed.Version}
			file, err := client.DownloadOfficialAlipanSelection(r.Context(), p.Session, selected)
			defer clear(file.Data)
			if !s.regionalAfterProvider(w, r, p, err) {
				return
			}
			writeAlipanAttachment(w, file)
			return
		}
		var in struct {
			ID       string              `json:"id"`
			Selected *cloudstorage.Entry `json:"selected,omitempty"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		grant, ok := regionalBaiduDirectoryGrant(w, r, provider)
		if !ok {
			return
		}
		if grant != "" && in.Selected == nil {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		var file cloudstorage.Download
		var e error
		if in.Selected != nil {
			if provider != "baidu" || in.ID != in.Selected.ID {
				problem(w, http.StatusBadRequest, "invalid_input")
				return
			}
			downloader, ok := c.(*cloudstorage.BrowserConnection)
			if !ok {
				problem(w, http.StatusNotFound, "cloud_storage_unavailable")
				return
			}
			if grant == "" {
				file, e = downloader.DownloadBaiduSelection(r.Context(), p.Session, *in.Selected)
			} else {
				file, e = downloader.DownloadBaiduSelectionReviewed(r.Context(), p.Session, grant, *in.Selected)
			}
		} else if provider == "alipan-reference" {
			type onlyReference interface {
				AlipanReferenceDownload(context.Context, string, string) (cloudstorage.Download, error)
			}
			d, ok := c.(onlyReference)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			file, e = d.AlipanReferenceDownload(r.Context(), p.Session, in.ID)
		} else {
			file, e = c.Download(r.Context(), p.Session, in.ID)
		}
		defer clear(file.Data)
		if !s.regionalAfterBaiduDirectoryRead(w, r, p, c, grant, e) {
			return
		}
		writeRegionalAttachment(w, file)
	default:
		problem(w, 404, "not_found")
	}
}
func writeAlipanAttachment(w http.ResponseWriter, file cloudstorage.Download) {
	w.Header().Set("X-Happy-Alipan-Version", file.Entry.Version)
	w.Header().Set("X-Happy-Alipan-ID", file.Entry.ID)
	w.Header().Set("X-Happy-Alipan-Name", url.PathEscape(file.Entry.Name))
	writeRegionalAttachment(w, file)
}

// A supplied review never falls back to the newest grant. Omitting it keeps
// compatibility for API clients that deliberately operate on the current lease.
func regionalBaiduDirectoryGrant(w http.ResponseWriter, r *http.Request, provider string) (string, bool) {
	if provider != "baidu" {
		return "", true
	}
	grants := r.Header.Values("X-Happy-Baidu-Directory-Grant")
	if len(grants) == 0 {
		return "", true
	}
	w.Header().Set("Cache-Control", "no-store")
	if len(grants) != 1 || len(grants[0]) != 43 {
		problem(w, http.StatusBadRequest, "invalid_input")
		return "", false
	}
	return grants[0], true
}

func (s *Server) regionalAfterBaiduDirectoryRead(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, grant string, err error) bool {
	if grant != "" && !errors.Is(err, cloudstorage.ErrBaiduGrant) {
		current := c.Status(p.Session)
		if errors.Is(err, cloudstorage.ErrBaiduRecoveryGrant) ||
			!current.Connected || !current.Directory || current.BaiduGrantID != grant {
			if s.regionalAfterProvider(w, r, p, nil) {
				problem(w, http.StatusPreconditionFailed, "baidu_directory_review_changed")
			}
			return false
		}
	}
	return s.regionalAfterProvider(w, r, p, err)
}

func writeRegionalAttachment(w http.ResponseWriter, file cloudstorage.Download) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file.Entry.Name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(file.Data)))
	w.Header().Set("X-Happy-SHA256", file.SHA256)
	w.Write(file.Data)
}
func (s *Server) regionalAfterProvider(w http.ResponseWriter, r *http.Request, p core.Principal, e error) bool {
	if st := s.runningBuildAuthority(r, p); st != 200 {
		problem(w, st, "cloud_storage_owner_required")
		return false
	}
	if errors.Is(e, cloudstorage.Err115Unavailable) {
		problem(w, http.StatusServiceUnavailable, "cloud_storage_provider_unavailable")
		return false
	}
	if errors.Is(e, cloudstorage.Err115Expired) || errors.Is(e, cloudstorage.ErrOfficial115Grant) || errors.Is(e, cloudstorage.ErrBaiduGrant) {
		problem(w, http.StatusGone, "cloud_storage_grant_expired")
		return false
	}
	if e != nil {
		problem(w, 409, "cloud_storage_operation_refused")
		return false
	}
	return true
}

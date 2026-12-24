package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/managementorigin"
	"happy.local/happy/internal/onedrive"
	"happy.local/happy/internal/staticassets"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type session struct {
	principal core.Principal
	expires   time.Time
}
type Server struct {
	containerBaidu         *baiduContainerOwner
	dsm                    *dsmReadback
	regionalStorage        map[string]regionalStorageProvider
	official115Settings    official115DeviceSettings
	officialAlipanSettings officialAlipanDeviceSettings
	managedBaidu           *managedBaiduSelection // set only during authorized native startup
	oneDriveUpload         *onedrive.UploadWorkflow
	oneDrive               *onedrive.Connection
	oneDriveControls       chan struct{}

	storagePairPresetMu     sync.Mutex
	storageScheduleMu       sync.Mutex
	storageSchedule         *storageScheduleJob
	baiduWriteReview        *baiduScheduledWriteReview
	baiduWriteReviewEpoch   uint64
	storageScheduleClosing  bool
	storageScheduleInterval time.Duration
	alipanImports           alipanImportEvidence

	mcpNativeLocalAvailable bool
	mcpControls             chan struct{}
	mcpReadMu               sync.Mutex
	mcpReadActive           map[[32]byte]bool
	mcpExternal             *core.ExternalMCPProfile
	mcpExternalSlot         chan struct{}
	mcpExternalIntent       *mcpExternalIntent
	mcpExternalGate         mcpExternalOwnerGate
	mcpBrowserOAuth         *mcpBrowserOAuthIntent
	nativeSMBStatus         func() core.NativeSMBStatus
	smbControl              *nativeSMBControl
	nativeSMBSetup          *nativeSMBSetupRoutes
	nativeFRPStatus         func() core.NativeFRPLocalStatus
	frpPeerStatus           func() core.FRPPeerStatus
	managedSTCP             http.HandlerFunc
	namedFRP                NamedFRPManager
	frpVisitor              FRPVisitorManager
	frpConnector            FRPVisitorManager
	frpRelay                FRPVisitorManager
	frpRelaySecondary       FRPVisitorManager
	frpVisitorSecondary     FRPVisitorManager
	frpConnectorSecondary   FRPVisitorManager
	ordinaryFRPTCP          OrdinaryTCPManager
	acmeControls            chan struct{}
	acmeInstallations       map[string]*core.ACMEInstallation
	terminalSockets         chan struct{}
	terminalControls        chan struct{}
	deviceRequests          map[string]deviceRequestIntent
	deviceRates             map[string]deviceRateWindow
	deviceControls          chan struct{}
	passkeyLogins           map[string]passkeyLoginIntent
	passkeyControls         chan struct{}
	cloudflaredControls     chan struct{}
	oidcLogins              map[string]oidcLoginIntent
	rcloneControls          chan struct{}
	webdavControls          chan struct{}
	davMkdir                atomic.Pointer[davMkdirBinding]
	davCreate               atomic.Pointer[davMkdirBinding]
	davSync                 *davSyncHandler
	davRename               atomic.Pointer[davMkdirBinding]
	davDelete               atomic.Pointer[davDeleteBinding]
	davFiles                atomic.Pointer[davFilesSource]
	davRegistry             *core.NativeDAVRegistry
	davRegistryMu           sync.Mutex
	davRegistryIntent       *davRegistrationIntent
	davCatalogIntent        *davCatalogIntent
	davCredentialDirectory  *core.NativeDAVCredentialDirectory
	davRegistryUncertain    bool
	files                   http.Handler
	fileControls            chan struct{}
	folderResume            folderResumeState
	folderMountedMedia      mountedMediaReviewStage
	icons                   http.Handler
	loginIntents            map[string]loginIntent
	sessionIntents          map[string]string
	stampKey                [32]byte
	loginBuckets            map[string]int
	certificateBudget       chan struct{}
	importBudget            chan struct{}
	gateway                 *core.Gateway
	host                    string
	origin                  string
	requireTLS              bool
	mu                      sync.Mutex
	sessions                map[string]session
	attempts                int
	window                  time.Time
	static                  http.Handler
	oldPage, oldETag        string
	oldNames                map[string]bool
	console                 *console
	dockerControls          chan struct{}

	mcpNativeOwnerOffAvailable bool
}

func New(g *core.Gateway, host string, assets fs.FS) *Server {
	return newWithOrigin(g, host, "http://"+host, false, assets)
}
func NewWithOrigin(g *core.Gateway, origin string, assets fs.FS) (*Server, error) {
	u, e := managementorigin.Parse(origin)
	if e != nil {
		return nil, e
	}
	return newWithOrigin(g, u.Host, origin, true, assets), nil
}
func newWithOrigin(g *core.Gateway, host, origin string, required bool, assets fs.FS) *Server {
	s := &Server{mcpControls: make(chan struct{}, 4), acmeControls: make(chan struct{}, 2), dockerControls: make(chan struct{}, 2), cloudflaredControls: make(chan struct{}, 2), deviceControls: make(chan struct{}, 2), terminalSockets: make(chan struct{}, 2), terminalControls: make(chan struct{}, 2), origin: origin, requireTLS: required, passkeyControls: make(chan struct{}, 2), webdavControls: make(chan struct{}, 8), rcloneControls: make(chan struct{}, 2), fileControls: make(chan struct{}, 8), stampKey: newStampKey(), loginIntents: map[string]loginIntent{}, sessionIntents: map[string]string{}, loginBuckets: map[string]int{}, certificateBudget: make(chan struct{}, 1), importBudget: make(chan struct{}, 1), gateway: g, host: host, sessions: map[string]session{}, window: time.Now()}
	if assets != nil {
		s.static = staticassets.New(assets)
		s.oldPage, s.oldETag = oldConsolePage(assets)
		s.oldNames = oldTopLevel(assets)
	}
	if required && origin == dsmManagementOrigin {
		s.dsm = installedDSMReadback(g)
	}
	s.files, _ = g.NewFileBrowserHandler(origin, s.fileAccess)
	s.icons, _ = g.NewIconLibraryHandler(origin, s.iconLease)
	return s
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, code string) {
	write(w, status, map[string]string{"code": code})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if _, ok := v.(*core.Spec); ok {
		return decodeFrontendTLS(w, r, v)
	}
	return decodeLimit(w, r, v, 64<<10)
}
func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		problem(w, 400, "invalid_input")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		problem(w, 400, "invalid_input")
		return false
	}
	return true
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if s.requireTLS && r.TLS == nil {
		fileServerProblem(w, 403, "tls_required")
		return
	}
	if r.Host != s.host {
		fileServerProblem(w, 403, "host_denied")
		return
	}
	origins := r.Header.Values("Origin")
	if s.requireTLS && (len(origins) > 1 || len(origins) == 1 && origins[0] != s.origin || r.Method != "GET" && len(origins) != 1) {
		fileServerProblem(w, 403, "origin_denied")
		return
	}
	if s.managedSTCP != nil && r.URL.Path == "/api/frp-peer/managed-stcp" {
		s.managedSTCP(w, r)
		return
	}
	if r.URL.Path == namedFRPPairPath {
		s.serveNamedFRP(w, r)
		return
	}
	if r.URL.Path == ordinaryFRPTCPConfigPath || r.URL.Path == ordinaryFRPTCPConfigReviewPath {
		s.serveOrdinaryFRPTCPConfig(w, r)
		return
	}
	if r.URL.Path == ordinaryFRPTCPPath || r.URL.Path == ordinaryFRPTCPReviewPath {
		s.serveOrdinaryFRPTCP(w, r)
		return
	}
	if managedFRPPeerPath(r.URL.Path) {
		s.serveFRPVisitor(w, r)
		return
	}
	if r.URL.Path == frpPeerStatusPath {
		s.serveFRPPeerStatus(w, r)
		return
	}
	if r.URL.Path == managedFRPLocalStatusPath {
		s.serveNativeFRPLocalStatus(w, r)
		return
	}
	if r.URL.Path == smbRetirePreview || r.URL.Path == smbRetireExecute || r.URL.Path == smbRetireReceipt || smbDataFreezePath(r.URL.Path) {
		s.serveSMBRetirement(w, r)
		return
	}
	if managedSMBSetupPathMatches(r.URL.Path) {
		s.serveNativeSMBSetup(w, r)
		return
	}
	if r.URL.Path == managedSMBStatusPath {
		s.serveNativeSMBStatus(w, r)
		return
	}
	if mcpBrowserOAuthPath(r.URL.Path) {
		s.serveMCPBrowserOAuth(w, r)
		return
	}
	if r.URL.Path == mcpExternalPath || r.URL.Path == mcpExternalPath+"/preview" || r.URL.Path == mcpExternalPath+"/execute" || r.URL.Path == mcpExternalPath+"/cancel" {
		s.serveExternalMCP(w, r)
		return
	}
	if r.URL.Path == "/api/onedrive/upload/oauth/callback" {
		s.oneDriveUploadCallback(w, r)
		return
	}
	if r.URL.Path == "/api/onedrive/oauth/callback" {
		s.oneDriveCallback(w, r)
		return
	}
	if r.URL.Path == "/cloud-storage" || r.URL.Path == "/cloud-storage/google-picker" || strings.HasPrefix(r.URL.Path, regionalPrefix) {
		s.regionalStorageRoute(w, r)
		return
	}
	if r.URL.Path == "/api/mcp/read" {
		s.serveMCPRead(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/acme") {
		s.acmeManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/cloudflared") {
		s.serveCloudflaredManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/terminal") {
		s.terminalManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/device-identity") {
		s.serveDeviceIdentity(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/passkey") {
		s.servePasskey(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/webdav") {
		s.serveWebDAVManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/files") {
		s.serveFiles(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/docker") {
		s.dockerManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/ftp") {
		s.ftpManagement(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/dlna") {
		s.serveDLNA(w, r)
		return
	}
	if r.Host != s.host {
		problem(w, 403, "host_denied")
		return
	}
	if r.URL.Path == "/health/ready" {
		s.readiness(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.URL.Path == "/mcp" || r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		s.serveStatic(w, r)
		return
	}
	if r.Method != "GET" && r.Header.Get("Origin") != s.origin {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == "/api/oidc/callback" {
		serveOIDCCallbackPage(w, r)
		return
	}
	if r.URL.Path == "/api/oidc/callback-script" {
		serveOIDCCallbackScript(w, r)
		return
	}
	if r.URL.Path == "/api/oidc/providers" || r.URL.Path == "/api/oidc/begin" || r.URL.Path == "/api/oidc/complete" || r.URL.Path == "/api/oidc/cancel" {
		s.oidcLogin(w, r)
		return
	}
	if r.URL.Path == "/api/logout" {
		s.logoutSession(w, r)
		return
	}
	if r.URL.Path == "/api/auth/mode" {
		s.authenticationMode(w, r)
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		s.login(w, r)
		return
	}
	if r.URL.Path == "/api/setup" {
		s.setup(w, r)
		return
	}
	if r.URL.Path == "/api/settings/public" {
		s.publicSettings(w, r)
		return
	}
	p, ok := s.authenticate(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	if !s.trackedSessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	switch r.URL.Path {
	case "/api/settings":
		s.settings(w, r, p)
	case "/api/overview":
		s.overview(w, r, p)
	case "/api/services":
		s.services(w, r, p)
	case "/api/ddns/read-check/prepare", "/api/ddns/read-check/enable", "/api/ddns/read-check/status", "/api/ddns/read-check/cancel", "/api/ddns/read-check/discard-review":
		s.ddnsReadOnlyCheck(w, r, p)
	case "/api/ddns/cloudflare/descriptor", "/api/ddns/cloudflare/preview", "/api/ddns/cloudflare/execute", "/api/ddns/cloudflare/receipt", "/api/ddns/cloudflare/read-current":
		s.cloudflareDNS(w, r, p)
	case "/api/assistant/local/descriptor", "/api/assistant/local/preview", "/api/assistant/local/execute", "/api/assistant/local/status", "/api/assistant/local/result", "/api/assistant/local/cancel", "/api/assistant/local/review-cancel":
		s.localAI(w, r, p)
	case cloudAssistantPrefix + "descriptor", cloudAssistantPrefix + "preview", cloudAssistantPrefix + "execute", cloudAssistantPrefix + "result", cloudAssistantPrefix + "cancel":
		s.cloudAI(w, r, p)
	case "/api/http/waf", "/api/http/waf/stage", "/api/http/waf/preview", "/api/http/waf/execute", "/api/http/waf/cancel", "/api/http/waf/receipt":
		s.waf(w, r, p)
	case "/api/oidc/configuration", "/api/oidc/provider-preview", "/api/oidc/mapping-preview", "/api/oidc/execute", "/api/oidc/cancel-change":
		s.oidcManagement(w, r, p)
	case "/api/onedrive/upload/status", "/api/onedrive/upload/connect", "/api/onedrive/upload/advance", "/api/onedrive/upload/disconnect", "/api/onedrive/upload/preview", "/api/onedrive/upload/commit", "/api/onedrive/upload/cancel", "/api/onedrive/upload/fill/preview", "/api/onedrive/upload/fill/commit", "/api/onedrive/upload/fill/cancel":
		s.oneDriveUploadManagement(w, r, p)
	case "/api/onedrive/pair-schedule/status", "/api/onedrive/pair-schedule/start", "/api/onedrive/pair-schedule/stop":
		s.storageScheduleRoute(w, r, p, oneDrivePairSchedule)
	case "/api/onedrive/schedule/status", "/api/onedrive/schedule/start", "/api/onedrive/schedule/stop":
		s.storageScheduleRoute(w, r, p, "onedrive")
	case "/api/onedrive/import/preview", "/api/onedrive/import/commit":
		s.oneDriveImport(w, r, p)
	case "/api/onedrive/status", "/api/onedrive/connect", "/api/onedrive/confirm", "/api/onedrive/disconnect", "/api/onedrive/list", "/api/onedrive/download", "/api/onedrive/download-reviewed", "/api/onedrive/narrow", "/api/onedrive/export":
		s.oneDriveManagement(w, r, p)
	case "/api/rclone/capability", "/api/rclone/preview", "/api/rclone/execute", "/api/rclone/review-cancel", "/api/rclone/receipt", "/api/rclone/progress", "/api/rclone/cancel", "/api/rclone/reconcile", "/api/rclone/download":
		s.rclone(w, r)
	case "/api/http/auth/stage", "/api/http/auth/discard", "/api/http/auth/preview":
		s.businessAuth(w, r, p)
	case "/api/icons", "/api/icons/image", "/api/icons/preview-image", "/api/icons/preview", "/api/icons/execute", "/api/icons/cancel", "/api/icons/receipt":
		s.icons.ServeHTTP(w, r)
	case "/api/http/tls/device-gate", "/api/http/tls", "/api/http/tls/material", "/api/http/tls/preview", "/api/http/tls/execute", "/api/http/tls/cancel", "/api/http/tls/receipt", "/api/http/tls/pair-renewal", "/api/http/tls/managed-receiver", "/api/http/tls/frontend-receiver", "/api/http/tls/managed-sender", "/api/http/tls/compose-pair-setup", "/api/http/tls/compose-pair-mapping", "/api/http/tls/manual-custody", "/api/http/tls/file-source":
		s.frontendTLS(w, r, p)
	case "/api/account/sessions-selective-preview", "/api/account/sessions-selective-execute", "/api/account/sessions-selective-cancel", "/api/account/sessions-preview", "/api/account/sessions-execute", "/api/account/sessions-cancel", "/api/account/scope-preview", "/api/account/scope-execute", "/api/account/scope-cancel", "/api/account/credential-preview", "/api/account/credential-execute", "/api/account/credential-cancel", "/api/account/list", "/api/account/access-preview", "/api/account/access-execute", "/api/account/access-cancel", "/api/account/profile", "/api/account/profile-preview", "/api/account/profile-execute", "/api/account/profile-cancel":
		s.accountProfile(w, r, p)
	case "/api/account/sessions":
		s.listAccountSessions(w, r, p)
	case "/api/account/me":
		s.currentAccount(w, r, p)
	case "/api/ddns/fixture-preview", "/api/ddns/verify-fixture":
		s.ddnsFixture(w, r, p)
	case "/api/certificates/inspect":
		s.inspectCertificate(w, r, p)
	case "/api/certificates/preview", "/api/certificates/read", "/api/certificates/restore-preview", "/api/certificates/export":
		s.certificateInventory(w, r, p)
	case "/api/management/build":
		s.runningBuild(w, r, p)
	case "/api/grpc/upstream-health":
		s.serveGRPCUpstreamHealth(w, r, p)
	case "/api/storage/capacity":
		s.serveStorageCapacity(w, r, p, s.gateway.ReadStorageCapacity)
	case "/api/mcp/grants", "/api/mcp/grants/preview", "/api/mcp/grants/execute", "/api/mcp/grants/receipt", "/api/mcp/grants/cancel", "/api/mcp/grants/revoke", "/api/mcp/grants/retire":
		s.serveMCPGrants(w, r, p)
	case "/api/state":
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		state, e := s.gateway.PublicState(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, struct {
			core.State
			FileBrowser                core.FileBrowserCapability `json:"fileBrowser"`
			SessionStamp               string                     `json:"sessionStamp"`
			OwnerStamp                 string                     `json:"ownerStamp"`
			CanWrite                   bool                       `json:"canWrite"`
			CanReadStorageCapacity     bool                       `json:"canReadStorageCapacity"`
			CanProbeGRPCUpstream       bool                       `json:"canProbeGRPCUpstream"`
			IdentityVersion            uint64                     `json:"identityVersion"`
			CanEditProfile             bool                       `json:"canEditProfile"`
			CanManageIcons             bool                       `json:"canManageIcons"`
			CanManageSchedules         bool                       `json:"canManageSchedules"`
			CanManageAccessLog         bool                       `json:"canManageAccessLog"`
			CanManageMCPGrants         bool                       `json:"canManageMCPGrants"`
			CanManageAccounts          bool                       `json:"canManageAccounts"`
			CanConfigurePrivateNetwork bool                       `json:"canConfigurePrivateNetwork"`
			CanConfigureBackendDNS     bool                       `json:"canConfigureBackendDNS"`
			PrivateNetworkBlocked      bool                       `json:"privateNetworkBlocked"`
			CanCheckDSM                bool                       `json:"canCheckDSM,omitempty"`
		}{state, state.FileBrowser, s.sessionStamp(p), s.ownerStamp(p), writeCapability(p), p.Role == "owner" && !p.Scoped, s.requireTLS && state.IdentityVersion > 0 && p.Role == "owner" && !p.Scoped, state.IdentityVersion, state.IdentityVersion > 0 && !state.WriteBlocked, s.gateway.CanManageIcons(p), state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, !state.WriteBlocked && p.Role == "owner" && !p.Scoped, s.gateway.CheckMCPGrantOwner(p) == nil, state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, s.gateway.CanConfigurePrivateNetwork(p), state.IdentityVersion > 0 && !state.WriteBlocked && p.Role == "owner" && !p.Scoped, s.gateway.PrivateNetworkBlocked(), s.canCheckDSM(p)})
	case "/api/wol/interfaces", "/api/wol/send-preview", "/api/wol/send-execute", "/api/wol/send-result", "/api/wol/unknown-acknowledge", "/api/wol/send-cancel":
		s.wol(w, r, p)
	case "/api/stun/probe-preview", "/api/stun/probe-execute", "/api/stun/probe-result", "/api/stun/probe-cancel":
		s.stun(w, r, p)
	case "/api/schedules", "/api/schedules/preview", "/api/schedules/execute", "/api/schedules/cancel", "/api/schedules/receipt", "/api/schedules/remove-preview", "/api/schedules/remove-execute", "/api/schedules/remove-cancel", "/api/schedules/remove-receipt":
		s.schedules(w, r, p)
	case "/api/access-log/policy", "/api/access-log/query", "/api/access-log/preview", "/api/access-log/execute", "/api/access-log/cancel", "/api/access-log/receipt":
		s.accessLog(w, r, p)
	case "/api/audit/query":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var q core.AuditQuery
		if !decode(w, r, &q) {
			return
		}
		page, e := s.gateway.QueryAudit(p, q)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, page)
	case "/api/services/bulk-stop/preview", "/api/services/bulk-stop/execute", "/api/services/bulk-stop/status", "/api/services/bulk-stop/cancel", "/api/services/bulk-stop/receipts":
		s.serveBulkStop(w, r, p)
	case "/api/services/export":
		s.serveServiceConfigExport(w, r, p, s.gateway.ExportServiceConfiguration)
	case "/api/audit/export-all":
		s.serveAuditFullExport(w, r, p, s.gateway.ExportAllAuditAs)
	case "/api/audit/export":
		s.serveAuditExport(w, r, p, s.gateway.ExportAuditAs)
	case "/api/ipdb/preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		select {
		case s.importBudget <- struct{}{}:
			defer func() { <-s.importBudget }()
		default:
			problem(w, 429, "ipdb_busy")
			return
		}
		var v struct {
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			Source   string `json:"source"`
			License  string `json:"license"`
			Data     []byte `json:"data"`
		}
		if !decodeLimit(w, r, &v, (16<<20)*4/3+65536) {
			return
		}
		plan, e := s.gateway.PreviewIPDatabase(p, v.Name, v.Source, v.License, v.Data, v.Priority)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/ipdb/restore-preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Name    string  `json:"name"`
			Version *uint64 `json:"version"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		plan, e := s.gateway.PreviewIPDBRestore(p, v.Name, *v.Version)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/ipdb/resolve":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Address string `json:"address"`
		}
		if !decode(w, r, &v) {
			return
		}
		result, e := s.gateway.QueryIPDatabases(p, v.Address)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, result)
	case "/api/ipdb/query":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Name    string `json:"name"`
			Address string `json:"address"`
		}
		if !decode(w, r, &v) {
			return
		}
		result, e := s.gateway.QueryIPDatabase(p, v.Name, v.Address)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, result)
	case "/api/preview":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var spec core.Spec
		if !decode(w, r, &spec) {
			return
		}
		if spec.Listen == s.host || spec.Target == s.host || spec.DDNS != nil && spec.DDNS.Endpoint == s.host {
			problem(w, 400, "management_target_denied")
			return
		}
		plan, e := s.gateway.Preview(p, spec)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/execute":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decode(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.Execute(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/cancel":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decode(w, r, &v) {
			return
		}
		if e := s.gateway.Cancel(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]string{"status": "cancelled"})
	case "/api/assistant":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var v struct {
			Message string `json:"message"`
		}
		if !decode(w, r, &v) {
			return
		}
		if len(v.Message) > 4000 {
			problem(w, 400, "invalid_input")
			return
		}
		state, e := s.gateway.Snapshot(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]any{"adapter": "test-readonly", "writesAvailable": false, "cloudSending": false, "evidenceAt": time.Now().UTC(), "version": state.Version, "services": core.SummarizeServices(state.Services), "runtime": state.Runtime, "messageKey": "assistant_readonly"})
	default:
		problem(w, 404, "not_found")
	}
}
func (s *Server) authenticate(r *http.Request) (core.Principal, bool) {
	c, e := r.Cookie(core.ManagementCookieName)
	if e != nil {
		return core.Principal{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[c.Value]
	if !ok || time.Now().After(v.expires) {
		s.removeSessionLocked(c.Value)
		return core.Principal{}, false
	}
	// A signed-in session slides with each request, up to its limit.
	if v.principal.IdentityEpoch != "" {
		if issued, e := s.gateway.RenewManagementSession(v.principal); e == nil {
			v.expires = issued.ExpiresAt
			s.sessions[c.Value] = v
			return v.principal, true
		}
	}
	if s.gateway.CheckPrincipal(v.principal) != nil {
		s.removeSessionLocked(c.Value)
		return core.Principal{}, false
	}
	return v.principal, true
}
func (s *Server) err(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 400
	switch code {
	case "unauthorized":
		status = 401
	case "wol_owner_required", "wol_network_blocked", "forbidden", "approval_binding", "network_owner_required", "network_management_policy_required":
		status = 403
	case "wol_unavailable":
		status = 404
	case "wol_frontier_conflict", "wol_ack_required", "wol_ack_stale", "wol_ack_expired", "wol_interface_changed", "network_change_requires_stop", "approval_family", "session_selection_conflict", "approval_consumed", "ddns_reconcile_required", "config_conflict", "identity_conflict", "idempotency_conflict":
		status = 409
	case "storage_capacity_busy", "wol_busy", "wol_stage_capacity", "frontend_tls_busy", "stun_busy", "schedule_busy", "access_log_busy", "ddns_busy", "password_busy", "rate_limited", "intent_capacity", "session_capacity":
		status = 429
	case "wol_platform_unsupported", "wol_interface_unavailable", "wol_interface_limit", "wol_receipt_invalid", "schedule_blocked", "schedule_storage_unknown", "access_log_blocked", "access_log_unknown", "intent_key_exhausted", "storage_failed", "outcome_unknown", "recovery_required", "audit_busy", "audit_capacity":
		status = 503
	}
	problem(w, status, code)
}

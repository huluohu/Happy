package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

type Gateway struct {
	backendDNSPreflights       map[string]context.CancelFunc
	backendDNSPreflightWorkers sync.WaitGroup
	backendDNSFences           map[string]*backendDNSFence
	backendDNSBudget           chan struct{}
	frontendTLSProvider        *frontendTLSProvider
	frontendTLSStages          map[string]frontendTLSStage
	frontendTLSApprovals       map[string]frontendTLSApproval
	stunActive                 map[string]*stunRun
	stunWorkers                sync.WaitGroup

	scheduler *scheduler
	closeDone chan struct{}

	accessLogs       *accessLogStore
	accessLogPlans   map[string]AccessLogPlan
	accessLogUnknown map[string]AccessLogReceipt

	privateNetworkBlocked  bool
	managementNetwork      netip.Prefix
	managementPort         int
	managementHost         string
	sessionAuthorities     map[string]*principalAuthority
	accountPolicy          *identity.PasswordPolicy
	accountIntents         *identity.Intents
	accountPlans           map[string]*accountApproval
	ddnsReadBudget         chan struct{}
	certificateBudget      chan struct{}
	signerReferenceJournal *signerReferenceJournal
	sharedTLSModels        map[string]*sharedTLSModelState
	sharedTLSVersions      []*sharedTLSModelVersion
	sharedTLSBorrowCount   int
	sharedTLSCleanupFailed bool
	signerReferenceBlocked bool
	signerReferenceStages  map[string]*signerReferenceStage
	signerReferenceBudget  chan struct{}
	signerPairSource       signerPairSource
	signerPairBudget       chan struct{}
	ipdbPlans              map[string]*ipDatabase
	ipdbActive             map[string]*ipDatabase
	ipdbBudget             chan struct{}
	ipdbReadBudget         chan struct{}
	auditKey               [32]byte
	auditBudget            chan struct{}
	exportBudget           chan struct{}
	connectionBudget       chan struct{}
	writer                 stateWriter
	lock                   *os.File
	mu                     sync.Mutex
	path                   string
	state                  diskState
	plans                  map[string]Plan
	forwards               map[string]*forward
	httpListeners          map[string]*sharedHTTPListener
	runtime                map[string]string
	now                    func() time.Time
	closed                 bool
	identityRequired       bool
}

func NewID() string {
	b := make([]byte, 24)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func Open(path string) (*Gateway, error) { return OpenWithOptions(path, OpenOptions{}) }
func OpenWithOptions(path string, options OpenOptions) (*Gateway, error) {
	var managementNetwork netip.Prefix
	if options.ManagementNetwork != "" {
		var ok bool
		managementNetwork, ok = PrivateNetworkPrefix(options.ManagementNetwork)
		if !ok {
			return nil, fail("network_management_policy_required")
		}
	}
	managementHost := options.ManagementHost
	if managementHost == "" {
		managementHost = "127.0.0.1"
	}
	if !canonicalManagementHost(managementHost) {
		return nil, fail("network_management_policy_required")
	}
	managementPort := options.ManagementPort
	if managementPort == 0 {
		managementPort = 16666
	}
	if managementPort < 1024 || managementPort > 65535 {
		return nil, fail("network_management_port_reserved")
	}
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	lock, e := lockState(path)
	if e != nil {
		return nil, e
	}
	// Even malformed or dangling entries indicate an unfinished local identity
	// transition. Refuse before loading, saving or restoring any listener.
	if _, pending := os.Lstat(path + ".identity-pending"); !os.IsNotExist(pending) {
		lock.Close()
		return nil, fail("identity_recovery_required")
	}
	s, e := load(path)
	if e != nil {
		lock.Close()
		return nil, e
	}
	if e = validateIdentityStorage(path, s); e != nil {
		lock.Close()
		return nil, e
	}
	for _, spec := range s.Services {
		if e := (&Gateway{managementHost: managementHost, managementPort: managementPort, managementNetwork: managementNetwork}).backendDNSManagement(spec); e != nil {
			lock.Close()
			return nil, e
		}
		if spec.Network != nil {
			if e := validateNetworkDeployment(spec, options.PrivateNetworkBlocked, managementNetwork); e != nil {
				lock.Close()
				return nil, e
			}
			if s.Identity == nil {
				lock.Close()
				return nil, fail("network_owner_required")
			}
			if e := validate(spec); e != nil {
				lock.Close()
				return nil, e
			}
		}
		if hasBackendAuthority(spec) && s.Identity == nil {
			lock.Close()
			return nil, fail("backend_dns_owner_required")
		}
		if e := validateRedirectManagementHost(spec, managementHost); e != nil {
			lock.Close()
			return nil, e
		}
		if e := validateSTUNManagement(spec, managementPort); e != nil {
			lock.Close()
			return nil, e
		}
		if e := validateManagementPort(spec, managementPort); e != nil {
			lock.Close()
			return nil, e
		}
	}
	if e := validatePrivateManagementChains(s.Services, managementPort); e != nil {
		lock.Close()
		return nil, e
	}
	if options.StartupCheck != nil {
		mode := "bootstrap-token"
		if s.Identity != nil {
			mode = "local-account"
		}
		if e = options.StartupCheck(mode); e != nil {
			lock.Close()
			return nil, e
		}
	}
	if s.Schema == 1 {
		b, e := os.ReadFile(path)
		if e != nil {
			lock.Close()
			return nil, e
		}
		backup, e := os.OpenFile(path+".v1.backup", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if os.IsExist(e) {
			previous, readErr := os.ReadFile(path + ".v1.backup")
			if readErr != nil || !bytes.Equal(previous, b) {
				lock.Close()
				return nil, fail("migration_backup_conflict")
			}
		} else {
			if e != nil {
				lock.Close()
				return nil, e
			}
			_, e = backup.Write(b)
			if e == nil {
				e = backup.Sync()
			}
			backup.Close()
			if e != nil {
				lock.Close()
				return nil, e
			}
		}

		s.Schema = 2
	}
	if e := validateServices(s.Services); e != nil {
		lock.Close()
		return nil, e
	}
	s.WriteBlocked = false
	g := &Gateway{managementHost: managementHost, managementPort: managementPort, accountPolicy: options.PasswordPolicy, ddnsReadBudget: make(chan struct{}, 2), certificateBudget: make(chan struct{}, 2), signerPairBudget: make(chan struct{}, 2), signerReferenceBudget: make(chan struct{}, 2), signerReferenceStages: map[string]*signerReferenceStage{}, ipdbPlans: map[string]*ipDatabase{}, ipdbActive: map[string]*ipDatabase{}, ipdbBudget: make(chan struct{}, 2), ipdbReadBudget: make(chan struct{}, 64), auditBudget: make(chan struct{}, 4), exportBudget: make(chan struct{}, 2), auditKey: sha256.Sum256([]byte(NewID())), connectionBudget: make(chan struct{}, 128), writer: fileStateWriter{path}, lock: lock, path: path, state: s, plans: map[string]Plan{}, forwards: map[string]*forward{}, runtime: map[string]string{}, now: time.Now}
	g.accessLogs, e = openAccessLog(path + ".access.json")
	if e != nil {
		lock.Close()
		return nil, e
	}
	g.scheduler = newScheduler(path + ".schedules.json")
	g.privateNetworkBlocked = options.PrivateNetworkBlocked
	g.managementNetwork = managementNetwork
	for i := range g.state.Jobs {
		if g.state.Jobs[i].Status == "running" {
			g.state.Jobs[i].Status = "unknown"
			g.state.Jobs[i].Code = "interrupted"
			g.state.Audit = append(g.state.Audit, Audit{JobID: g.state.Jobs[i].ID, Actor: g.state.Jobs[i].Actor, Action: "recovery", Digest: g.state.Jobs[i].Digest, Status: "unknown", At: g.now(), Service: g.state.Jobs[i].Service})
		}
	}
	for _, s := range g.state.Services {
		if !s.Enabled {
			g.runtime[s.Name] = "stopped"
			continue
		}
		if validate(s) != nil {
			g.Close()
			return nil, fail("invalid_saved_spec")
		}
		if hasBackendAuthority(s) && unresolvedBackendDNSJob(g.state, s.Name) {
			g.backendDNSFenceLocked(s.Name).block(&BackendDNSDiagnostic{Code: "backend_dns_requires_stop"})
			g.runtime[s.Name] = "failed"
			continue
		}
		if s.Kind == "stun" {
			g.runtime[s.Name] = "stun_configured"
			continue
		}
		if s.Kind == "ddns" {
			g.runtime[s.Name] = "ddns_fixture_configured"
			continue
		}
		if s.Kind == "certificate" {
			g.runtime[s.Name] = "ready"
			continue
		}
		if s.Kind == "ipdb" {
			db, e := g.loadIPDatabase(s)
			if e != nil {
				g.runtime[s.Name] = "failed"
				continue
			}
			g.ipdbActive[s.Name] = db
			g.runtime[s.Name] = "ready"
			continue
		}
		f, e := g.prepareForward(s)
		if e != nil {
			g.runtime[s.Name] = "failed"
			continue
		}
		g.forwards[s.Name] = f
		g.runtime[s.Name] = "listening"
		f.start()
	}
	g.syncHTTPListenersLocked()
	g.state.AppliedVersion = g.state.Version
	for _, s := range g.runtime {
		if s == "failed" {
			g.state.AppliedVersion = 0
		}
	}
	if e = save(path, g.state); e != nil {
		g.Close()
		return nil, e
	}
	g.startScheduler()
	return g, nil
}
func (g *Gateway) Close() {
	g.mu.Lock()
	if g.closed {
		done := g.closeDone
		g.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	g.closed = true
	g.cancelAllBackendPreflightsLocked()
	if g.frontendTLSProvider != nil {
		g.frontendTLSProvider.close()
	}
	g.cancelAllSTUNLocked("stun_cancelled")
	g.closeDone = make(chan struct{})
	done := g.closeDone
	if g.scheduler != nil {
		g.scheduler.stopLocked()
	}
	g.closeSharedTLSModelsLocked()
	if g.signerReferenceJournal != nil {
		g.signerReferenceJournal.Close()
	}
	if g.accountIntents != nil {
		g.accountIntents.Close()
	}
	g.accountPlans = nil
	g.sessionAuthorities = nil
	for _, f := range g.forwards {
		f.close()
	}
	if g.accessLogs != nil {
		g.accessLogs.close()
	}
	g.mu.Unlock()
	if g.scheduler != nil {
		g.scheduler.waitClose()
	}
	g.stunWorkers.Wait()
	g.backendDNSPreflightWorkers.Wait()
	if g.lock != nil {
		g.lock.Close()
	}
	close(done)
}
func authorize(p Principal, write bool) error {
	if len(p.Actor) > 256 || len(p.Session) > 256 || len(p.ServiceNames) > 128 {
		return fail("forbidden")
	}
	for name := range p.ServiceNames {
		if !namePattern.MatchString(name) {
			return fail("forbidden")
		}
	}
	if p.Actor == "" || p.Session == "" {
		return fail("unauthorized")
	}
	if p.Role != "owner" && p.Role != "viewer" {
		return fail("forbidden")
	}
	if write && p.Role != "owner" {
		return fail("forbidden")
	}
	return nil
}

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

func endpoint(s string) bool {
	h, p, e := net.SplitHostPort(s)
	n, err := strconv.Atoi(p)
	return e == nil && err == nil && h == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == p
}
func validate(s Spec) error {
	if e := validateBackendPool(s); e != nil {
		return e
	}
	if e := validateBackendDNS(s); e != nil {
		return e
	}
	if e := validateHTTPPlaintext(s); e != nil {
		return e
	}
	if s.FrontendProtocol != "" && (s.FrontendProtocol != "https" || s.Kind != "http") {
		return fail("frontend_tls_invalid")
	}
	if s.Kind == "stun" {
		return validateSTUN(s)
	}
	if s.STUN != nil {
		return fail("invalid_spec")
	}
	if e := validateCORS(s); e != nil {
		return e
	}
	if e := validateResponseHeaders(s); e != nil {
		return e
	}
	if e := validateHTTPRedirect(s); e != nil {
		return e
	}
	if e := validateHTTPHost(s); e != nil {
		return e
	}
	if e := validateHTTPPath(s); e != nil {
		return e
	}
	if e := validateNetwork(s); e != nil {
		return e
	}
	if s.Kind == "ddns" {
		return validateDDNS(s)
	}
	if s.DDNS != nil {
		return fail("ddns_invalid")
	}
	if s.Kind == "certificate" {
		return validateCertificateSpec(s)
	}
	if s.CertificatePEM != "" || s.CertificateSHA256 != "" {
		return fail("certificate_invalid")
	}
	if s.Kind == "ipdb" {
		return validateIPDBSpec(s)
	}
	if s.Database != nil || s.IPDBPriority != 0 {
		return fail("invalid_spec")
	}
	if s.UDPIdleSeconds < 0 || s.UDPIdleSeconds > 300 || s.UDPMaxSessions < 0 || s.UDPMaxSessions > 32 || s.Kind != "udp" && (s.UDPIdleSeconds != 0 || s.UDPMaxSessions != 0) {
		return fail("invalid_udp_policy")
	}
	if s.Kind == "udp" && (s.UpstreamScheme != "" || s.TLSRootPEM != "" || s.TLSServerName != "") {
		return fail("invalid_udp_policy")
	}
	if s.WebSocketMaxSeconds < 0 || s.WebSocketMaxSeconds > 3600 || s.WebSocket && serviceKind(s) != "http" || !s.WebSocket && s.WebSocketMaxSeconds != 0 {
		return fail("invalid_websocket_policy")
	}
	if s.Kind != "" && s.Kind != "tcp" && s.Kind != "http" && s.Kind != "static" && s.Kind != "udp" {
		return fail("invalid_spec")
	}
	if !namePattern.MatchString(s.Name) || s.Network == nil && !endpoint(s.Listen) {
		return fail("invalid_spec")
	}
	if s.Kind == "static" {
		if !namePattern.MatchString(s.Site) || s.Target != "" || s.UpstreamScheme != "" || s.TLSRootPEM != "" || s.TLSServerName != "" || (s.SiteDigest != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s.SiteDigest)) {
			return fail("invalid_site")
		}
		return nil
	}
	target, _, targetOK := targetEndpoint(s)
	if s.Site != "" || s.SiteDigest != "" || s.Network == nil && (!targetOK || (!loopbackBackend(target) || serviceKind(s) != "http" && target.Is6())) || s.Listen == s.Target {
		return fail("invalid_spec")
	}
	_, e := upstreamTLSConfig(s)
	return e
}
func digest(s Spec) string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (g *Gateway) Snapshot(p Principal) (State, error) {
	if e := g.authorizePrincipal(p, false); e != nil {
		return State{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return State{}, e
	}
	g.refreshRuntimeLocked()
	s := clone(g.state).State
	if g.state.Identity != nil {
		s.IdentityVersion = g.state.Identity.Version()
	}
	s.Runtime = map[string]string{}
	s.HTTPDiagnostics = map[string]HTTPDiagnostic{}
	for name, f := range g.forwards {
		if f.kind == "http" {
			s.HTTPDiagnostics[name] = f.httpDiagnostics()
		}
	}
	for _, spec := range g.state.Services {
		if hasBackendAuthority(spec) {
			if f := g.backendDNSFences[spec.Name]; f != nil && f.reason.Load() != nil {
				if _, exists := s.HTTPDiagnostics[spec.Name]; !exists {
					s.HTTPDiagnostics[spec.Name] = HTTPDiagnostic{Code: "no_traffic", BackendDNS: cloneBackendDNSDiagnostic(f.reason.Load())}
				}
			}
		}
	}
	for k, v := range g.runtime {
		s.Runtime[k] = v
	}
	return g.scopeState(p, s), nil
}
func (g *Gateway) Preview(p Principal, s Spec) (Plan, error) { return g.preview(p, s, nil) }
func (g *Gateway) preview(p Principal, s Spec, database *ipDatabase) (Plan, error) {
	return g.previewWithRestore(p, s, database, nil)
}
func (g *Gateway) previewWithRestore(p Principal, s Spec, database *ipDatabase, restore *objectRestoreApproval) (Plan, error) {
	return g.previewOperation(p, s, database, restore, "")
}
func (g *Gateway) previewOperation(p Principal, s Spec, database *ipDatabase, restore *objectRestoreApproval, operation string) (Plan, error) {
	if e := g.authorizePrincipal(p, true); e != nil {
		return Plan{}, e
	}
	if !auditAccess(p, s.Name) {
		return Plan{}, fail("forbidden")
	}
	if s.Kind == "certificate" {
		select {
		case g.certificateBudget <- struct{}{}:
			defer func() { <-g.certificateBudget }()
		default:
			return Plan{}, fail("certificate_busy")
		}
	}
	s = copySpec(s)
	if e := validateBackendPoolShape(s); e != nil {
		return Plan{}, e
	}
	if s.BackendPool != nil {
		for i := range s.BackendPool.Targets {
			if dns := s.BackendPool.Targets[i].BackendDNS; dns != nil {
				dns.Addresses = nil
				dns.CNAMEChain = nil
			}
		}
	}
	var dnsObservation *BackendDNSObservation
	var dnsError error
	s, dnsObservation, dnsError = g.observeBackendDNS(p, s)
	if dnsError != nil {
		return Plan{}, dnsError
	}
	s, dnsError = g.observeBackendPool(p, s)
	if dnsError != nil {
		return Plan{}, dnsError
	}
	var domainError error
	if s.Kind == "http" && s.HTTPHost != "" {
		if authority, e := canonicalBusinessAuthority(s.HTTPHost); e == nil {
			s.HTTPHost = authority
		} else {
			domainError = e
		}
	}
	s.HTTPResponseHeaders = canonicalResponseHeaders(s.HTTPResponseHeaders)
	s.HTTPCORS = canonicalCORS(s.HTTPCORS)
	if s.Kind == "ddns" && s.DDNS != nil {
		c, e := canonicalDDNS(*s.DDNS)
		if e != nil {
			return Plan{}, e
		}
		s.DDNS = &c
	}
	if e := validate(s); e != nil {
		return Plan{}, e
	}
	if s.Kind == "udp" {
		s.UDPIdleSeconds = int(udpIdle(s) / time.Second)
		s.UDPMaxSessions = udpLimit(s)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return Plan{}, e
	}
	if domainError != nil && !g.unchangedDomainLocked(s) {
		return Plan{}, domainError
	}
	if s.Kind == "http" && s.HTTPHost != "" {
		host, _, _ := net.SplitHostPort(s.HTTPHost)
		if (host == g.managementHost || isWildcardDomain(host) && domainPatternRank(g.managementHost, host) > 0) && (s.Enabled || !g.unchangedDomainLocked(s)) {
			return Plan{}, fail("invalid_http_host_policy")
		}
	}
	if host, _, _ := net.SplitHostPort(s.HTTPHost); isWildcardDomain(host) && g.state.Identity == nil {
		return Plan{}, fail("identity_uninitialized")
	}
	if e := g.frontendSpecLocked(p, &s); e != nil {
		return Plan{}, e
	}
	if e := validate(s); e != nil {
		return Plan{}, e
	}
	g.refreshRuntimeLocked()
	if e := g.backendDNSManagement(s); e != nil {
		return Plan{}, e
	}
	if e := g.sharedHTTPAuthorityLocked(p, s); e != nil {
		return Plan{}, e
	}
	if e := g.networkOwnerLocked(p, s); e != nil {
		return Plan{}, e
	}
	if e := validateRedirectManagementHost(s, g.managementHost); e != nil {
		return Plan{}, e
	}
	if e := validateSTUNManagement(s, g.managementPort); e != nil {
		return Plan{}, e
	}
	if e := validateManagementPort(s, g.managementPort); e != nil {
		return Plan{}, e
	}
	if hasBackendAuthority(s) && s.Enabled && !g.backendDNSActivationAllowedLocked(s) {
		return Plan{}, fail("backend_dns_requires_stop")
	}
	if f := g.forwards[s.Name]; hasBackendAuthority(s) && s.Enabled && f != nil && f.backendDNS != nil && !f.backendDNS.healthy() {
		return Plan{}, fail("backend_dns_requires_stop")
	}
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.Enabled && s.Enabled && (networkChanged(old, s) || !sameBackendPool(old, s)) {
			return Plan{}, fail("network_change_requires_stop")
		}
	}
	if s.Kind == "ddns" && g.ddnsUnknownLocked(s.Name) {
		return Plan{}, fail("ddns_reconcile_required")
	}
	if restore != nil && restore.BaseVersion != g.state.Version {
		return Plan{}, fail("config_conflict")
	}
	if g.closed {
		return Plan{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return Plan{}, fail("recovery_required")
	}
	if s.Kind == "ipdb" && database == nil {
		allowed := false
		for _, old := range g.state.Services {
			if old.Name == s.Name && old.Kind == "ipdb" && sameIPDB(old.Database, s.Database) {
				allowed = true
			}
		}
		if !allowed {
			return Plan{}, fail("ipdb_import_required")
		}
		if s.Enabled {
			var e error
			database, e = g.loadIPDatabase(s)
			if e != nil {
				return Plan{}, e
			}
		}
	}
	// Bound ephemeral approvals and durable records; fail explicitly rather than forgetting retry keys.
	for id, plan := range g.plans {
		if g.now().After(plan.Expires) {
			g.cancelBackendPreflightLocked(id)
			delete(g.plans, id)
			delete(g.ipdbPlans, id)
		}
	}
	if len(g.plans) >= 256 || len(g.state.Jobs) >= 10000 || !observationOperation(operation) && (len(g.state.Snapshots) >= 128 || len(g.state.Services) >= 128) {
		return Plan{}, fail("capacity")
	}
	if database != nil {
		total := len(database.data)
		for _, db := range g.ipdbPlans {
			total += len(db.data)
		}
		if total > 32<<20 {
			return Plan{}, fail("ipdb_limit")
		}
	}
	if s.Kind == "static" && s.Enabled {
		snapshot, e := loadSite(filepath.Join(filepath.Dir(g.path), "sites"), s.Site)
		if e != nil {
			return Plan{}, e
		}
		s.SiteDigest = snapshot.digest
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Kind != s.Kind && (v.Kind == "ddns" || s.Kind == "ddns") {
			return Plan{}, fail("ddns_kind_conflict")
		}
		if v.Name == s.Name && v.Kind != s.Kind && (v.Kind == "certificate" || s.Kind == "certificate") {
			return Plan{}, fail("certificate_kind_conflict")
		}
		if v.Name == s.Name && v.Listen == s.Listen && v.Enabled && s.Enabled && v.Kind == "static" && s.Kind == "static" && (v.Site != s.Site || v.SiteDigest != s.SiteDigest) {
			return Plan{}, fail("site_change_requires_restart")
		}
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Enabled && s.Enabled && !httpRequestPolicyEqual(v, s) {
			return Plan{}, fail("http_request_policy_change_requires_restart")
		}
		if v.Name == s.Name && v.Enabled && s.Enabled && !httpPathEqual(v, s) {
			return Plan{}, fail("http_path_change_requires_restart")
		}
		if v.Name == s.Name && v.Listen == s.Listen && v.Enabled && s.Enabled && !tlsPolicyEqual(v, s) {
			return Plan{}, fail("tls_policy_change_requires_restart")
		}
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Listen == s.Listen && v.Enabled && s.Enabled && v.Kind == "udp" && s.Kind == "udp" && (v.Target != s.Target || udpIdle(v) != udpIdle(s) || udpLimit(v) != udpLimit(s)) {
			return Plan{}, fail("udp_policy_change_requires_restart")
		}
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Listen == s.Listen && serviceKind(v) != serviceKind(s) && v.Enabled && s.Enabled {
			return Plan{}, fail("protocol_change_requires_new_port")
		}
	}
	for _, v := range g.state.Services {
		if v.Name != s.Name && !isPassive(v) && !isPassive(s) && v.Listen == s.Listen && v.Enabled && s.Enabled && !sharedHTTPPair(v, s) {
			return Plan{}, fail("listen_conflict")
		}
	}
	if e := validateServices(configServices(g.state.Services, s)); e != nil {
		return Plan{}, e
	}
	if e := validatePrivateManagementChains(configServices(g.state.Services, s), g.managementPort); e != nil {
		return Plan{}, e
	}
	if !hasBackendAuthority(s) && s.Network == nil && s.Enabled && s.Kind != "static" && !isPassive(s) && httpAction(s) != "redirect" {
		if e := preflightTarget(s); e != nil {
			return Plan{}, e
		}
	}

	plan := Plan{BackendDNS: dnsObservation, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, Operation: operation, ID: NewID(), Actor: p.Actor, Session: p.Session, Version: g.state.Version, After: s, Expires: g.now().Add(2 * time.Minute), Digest: digest(s)}
	if s.Kind == "http" && s.HTTPHost != "" {
		plan.HTTPDomainMode = "canonical"
		if domainError != nil {
			plan.HTTPDomainMode = "legacy-retained"
		}
	}
	if g.state.Identity != nil {
		plan.IdentityVersion = g.state.Identity.Version()
	}
	if restore != nil {
		plan.Operation = restore.Operation
		plan.RestoreVersion = restore.SnapshotVersion
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Listen == s.Listen && v.Enabled && s.Enabled && !tlsPolicyEqual(v, s) {
			return Plan{}, fail("tls_policy_change_requires_restart")
		}
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name {
			before := copySpec(v)
			plan.Before = &before
		}
	}
	if e := g.previewCapacity(plan); e != nil {
		return Plan{}, e
	}
	stored := plan
	stored.After = copySpec(plan.After)
	if plan.Before != nil {
		before := copySpec(*plan.Before)
		stored.Before = &before
	}
	g.plans[plan.ID] = stored
	if database != nil {
		g.ipdbPlans[plan.ID] = database
	}
	return plan, nil
}
func (g *Gateway) Cancel(p Principal, id string) error {
	if e := g.authorizePrincipal(p, true); e != nil {
		return e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	plan, ok := g.plans[id]
	if !ok {
		return fail("plan_missing")
	}
	if !auditAccess(p, plan.After.Name) {
		return fail("forbidden")
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return fail("approval_binding")
	}
	plan.Cancelled = true
	g.cancelBackendPreflightLocked(id)
	delete(g.ipdbPlans, id)
	g.plans[id] = plan
	return nil
}
func (g *Gateway) Execute(p Principal, id, key string) (Job, error) {
	if e := g.authorizePrincipal(p, true); e != nil {
		return Job{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	g.refreshRuntimeLocked()
	if g.closed {
		return Job{}, fail("closed")
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, exists := g.state.Keys[index]; exists {
		for _, j := range g.state.Jobs {
			if j.ID != jid {
				continue
			}
			if j.Operation == stunProbeOperation || j.Operation == frontendTLSOperation {
				return Job{}, fail("typed_operation_required")
			}
			if !auditAccess(p, j.Service) {
				return Job{}, fail("forbidden")
			}
			if id == j.PlanID {
				return cloneJob(j), nil
			}
			plan, exists := g.plans[id]
			if !exists {
				return Job{}, fail("idempotency_conflict")
			}
			if !auditAccess(p, plan.After.Name) {
				return Job{}, fail("forbidden")
			}
			if !g.planIdentityMatchesLocked(p, plan) {
				return Job{}, fail("approval_binding")
			}
			if plan.Digest != j.Digest || plan.Operation != j.Operation || plan.RestoreVersion != j.RestoreVersion {
				return Job{}, fail("idempotency_conflict")
			}
			return cloneJob(j), nil
		}
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	plan, ok := g.plans[id]
	if !ok {
		return Job{}, fail("plan_missing")
	}
	if plan.Operation == stunProbeOperation || plan.Operation == frontendTLSOperation {
		return Job{}, fail("typed_operation_required")
	}
	if !auditAccess(p, plan.After.Name) {
		return Job{}, fail("forbidden")
	}
	if e := g.sharedHTTPAuthorityLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := g.networkOwnerLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := validateRedirectManagementHost(plan.After, g.managementHost); e != nil {
		return Job{}, e
	}
	if e := validateManagementPort(plan.After, g.managementPort); e != nil {
		return Job{}, e
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
	}
	if observationOperation(plan.Operation) || plan.After.Network != nil || hasBackendAuthority(plan.After) {
		// A sync or failed private preflight may not increment config version.
		// Durable job identity, not an ephemeral plan deletion or caller key,
		// makes the approval single-use, including verified unknown outcomes.
		for _, old := range g.state.Jobs {
			if old.PlanID == plan.ID {
				return Job{}, fail("approval_consumed")
			}
		}
	}
	if len(g.state.Jobs) >= 10000 || !observationOperation(plan.Operation) && len(g.state.Snapshots) >= 128 {
		return Job{}, fail("capacity")
	}
	if plan.Cancelled {
		return Job{}, fail("cancelled")
	}
	if !g.now().Before(plan.Expires) {
		return Job{}, fail("approval_expired")
	}
	if plan.Version != g.state.Version {
		return Job{}, fail("config_conflict")
	}
	if e := g.backendDNSPlanActivationLocked(plan, ""); e != nil {
		return Job{}, e
	}
	if plan.After.Kind == "ddns" && g.ddnsUnknownLocked(plan.After.Name) {
		return Job{}, fail("ddns_reconcile_required")
	}
	j := Job{Operation: plan.Operation, RestoreVersion: plan.RestoreVersion, Service: plan.After.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now(), Version: g.state.Version + 1}
	if plan.Operation == ddnsSyncOperation {
		j.Version = g.state.Version
	}
	if e := g.operationCapacity(plan, j, index); e != nil {
		return Job{}, e
	}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	if plan.Operation == ddnsSyncOperation {
		status, code := runDDNSFixture(*plan.After.DDNS, j)
		return g.finishDDNSLocked(j, status, code, false)
	}
	var database *ipDatabase
	if plan.After.Kind == "ipdb" {
		database = g.ipdbPlans[id]
		if database != nil {
			if e := g.storeIPDatabase(database); e != nil {
				return g.finishFailure(j, "ipdb_storage")
			}
		}
		if database == nil && plan.After.Enabled {
			var e error
			database, e = g.loadIPDatabase(plan.After)
			if e != nil {
				return g.finishFailure(j, "ipdb_unavailable")
			}
		}
	}
	if (plan.After.Network != nil || hasBackendAuthority(plan.After)) && plan.After.Enabled && httpAction(plan.After) != "redirect" {
		var e error
		if hasBackendAuthority(plan.After) {
			e = g.preflightBackendDNSLocked(p, plan, j.ID)
		} else {
			e = preflightTarget(plan.After)
		}
		if e != nil {
			if problem, ok := e.(*Error); ok && problem.Code == "outcome_unknown" {
				return Job{}, e
			}
			return g.finishFailure(j, e.Error())
		}
	}
	if e := g.backendDNSPlanActivationLocked(plan, j.ID); e != nil {
		return g.finishFailure(j, e.Error())
	}
	var added *forward
	old := g.forwards[plan.After.Name]
	if !isPassive(plan.After) && plan.After.Enabled && !(hasBackendAuthority(plan.After) && plan.Before != nil && plan.Before.Enabled) && (old == nil || old.address() != plan.After.Listen || !old.healthy()) {
		var e error
		added, e = g.prepareForward(plan.After, hasBackendAuthority(plan.After) && (plan.Before == nil || !plan.Before.Enabled))
		if e != nil {
			if plan.After.Kind == "static" {
				if problem, ok := e.(*Error); ok {
					return g.finishFailure(j, problem.Code)
				}
			}
			return g.finishFailure(j, "listen_failed")
		}
	}
	next = clone(g.state)
	next.Snapshots = append(next.Snapshots, ConfigSnapshot{Version: next.Version, Services: append([]Spec{}, next.Services...)})
	found := false
	for i, s := range next.Services {
		if s.Name == plan.After.Name {
			next.Services[i] = plan.After
			found = true
		}
	}
	if !found {
		next.Services = append(next.Services, plan.After)
	}
	if protectedFrontendServices(next.Services) {
		frontendGroupSchema(&next)
	}
	domainPatternSchema(&next)
	backendDNSSchema(&next)
	next.Version++
	// Persist desired state and running job before touching active configuration.
	if e := g.writer.Save(next); e != nil {
		if added != nil {
			added.close()
		}
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	if !plan.After.Enabled {
		delete(g.backendDNSFences, plan.After.Name)
	}
	g.cancelSTUNServiceLocked(plan.After.Name, "stun_config_changed")
	if old != nil && (added != nil || !plan.After.Enabled || isPassive(plan.After)) {
		old.close()
		delete(g.forwards, plan.After.Name)
	}
	if added != nil {
		g.forwards[plan.After.Name] = added
		added.start()
	} else if old != nil && plan.After.Enabled {
		old.setSpec(plan.After)
	}
	g.syncHTTPListenersLocked()
	g.runtime[plan.After.Name] = "stopped"
	if plan.After.Enabled {
		g.runtime[plan.After.Name] = desiredRuntime(plan.After)
	}
	delete(g.ipdbActive, plan.After.Name)
	if plan.After.Kind == "ipdb" && plan.After.Enabled {
		g.ipdbActive[plan.After.Name] = database
	}
	delete(g.ipdbPlans, id)
	g.refreshRuntimeLocked()
	next = clone(g.state)
	next.AppliedVersion = next.Version
	for _, s := range next.Services {
		want := desiredRuntime(s)
		if g.runtime[s.Name] != want {
			next.AppliedVersion = 0
		}
	}
	j.Status = "succeeded"
	for i := range next.Jobs {
		if next.Jobs[i].ID == j.ID {
			next.Jobs[i] = j
			break
		}
	}
	action := serviceKind(plan.After) + ".configure"
	if plan.Operation == "ipdb.restore" || plan.Operation == "certificate.restore" {
		action = plan.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: p.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: plan.After.Name})
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	return cloneJob(j), nil
}
func (g *Gateway) finishFailure(j Job, code string) (Job, error) {
	next := clone(g.state)
	j.Status = "failed"
	j.Code = code
	for i := range next.Jobs {
		if next.Jobs[i].ID == j.ID {
			next.Jobs[i] = j
			break
		}
	}
	action := "service.configure"
	if j.Operation == "ipdb.restore" || j.Operation == "certificate.restore" {
		action = j.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: j.Service})
	if g.writer.Save(next) != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	return cloneJob(j), nil
}

// fence preserves observed intent but prohibits new mutations after an ambiguous disk result.
// Only a subsequent Open can reload persisted state and reconcile listener reality.
func (g *Gateway) fence(next diskState) {
	g.cancelAllSTUNLocked("stun_cancelled")
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	g.state.WriteBlocked = true
	g.cancelAllBackendPreflightsLocked()
	for _, s := range g.state.Services {
		if hasBackendAuthority(s) {
			g.backendDNSFenceLocked(s.Name).block(&BackendDNSDiagnostic{Code: "backend_dns_requires_stop"})
		}
	}
	for name, f := range g.forwards {
		if hasBackendAuthority(f.spec) {
			f.close()
			delete(g.forwards, name)
			g.runtime[name] = "failed"
		}
	}
	for i := range g.state.Jobs {
		if g.state.Jobs[i].Status == "running" || i == len(g.state.Jobs)-1 {
			g.state.Jobs[i].Status = "unknown"
			g.state.Jobs[i].Code = "persistence_uncertain"
			for n := range g.state.Audit {
				if g.state.Audit[n].JobID == g.state.Jobs[i].ID {
					g.state.Audit[n].Status = "unknown"
				}
			}
		}
	}
	// Uncertain plaintext permission must not keep an old or newly published
	// mixed listener alive. HTTPS-only confirmed listeners retain prior behavior.
	for listen, h := range g.httpListeners {
		mixed := false
		if current := h.frontendTLS.Load(); current != nil && len(current.policy.HTTPHosts)+len(current.policy.RedirectHosts) > 0 {
			mixed = true
		}
		for _, r := range g.state.TLSListeners {
			if r.Listen == listen && len(r.HTTPHosts)+len(r.RedirectHosts) > 0 {
				mixed = true
			}
		}
		if mixed {
			g.stopFrontendListenerLocked(listen)
		}
	}

}

func serviceKind(s Spec) string {
	if s.Kind == "http" || s.Kind == "static" || s.Kind == "udp" || isPassive(s) {
		return s.Kind
	}
	return "tcp"
}

func (g *Gateway) refreshRuntimeLocked() {
	if g.closed {
		return
	}
	for name, f := range g.forwards {
		if !f.healthy() {
			g.runtime[name] = "failed"
			g.state.AppliedVersion = 0
		}
	}
}

func desiredRuntime(s Spec) string {
	if !s.Enabled {
		return "stopped"
	}
	if s.Kind == "stun" {
		return "stun_configured"
	}
	if s.Kind == "ddns" {
		return "ddns_fixture_configured"
	}
	if isPassive(s) {
		return "ready"
	}
	return "listening"
}

func copySpec(s Spec) Spec {
	s.BackendDNS = copyBackendDNS(s.BackendDNS)
	s.BackendPool = copyBackendPool(s.BackendPool)
	if s.HTTPPlaintext != nil {
		p := *s.HTTPPlaintext
		s.HTTPPlaintext = &p
	}
	if s.STUN != nil {
		c := *s.STUN
		s.STUN = &c
	}
	s.HTTPCORS = copyCORS(s.HTTPCORS)
	s.HTTPResponseHeaders = append([]HTTPResponseHeader(nil), s.HTTPResponseHeaders...)
	s.Network = copyNetwork(s.Network)
	if s.DDNS != nil {
		c := *s.DDNS
		s.DDNS = &c
	}
	if s.Database != nil {
		db := *s.Database
		s.Database = &db
	}
	return s
}

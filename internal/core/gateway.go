package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/iconlibrary"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/oidcauth"
	"happy.local/happy/internal/passkey"
	"happy.local/happy/internal/waf"
	"happy.local/happy/internal/webdavservice"
	"happy.local/happy/internal/wolwire"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type Gateway struct {
	autoDNSConsoleReview      *ddnsCheckConsoleReview                 // guarded by mu
	autoDNSConsoleDiscarded   *ddnsCheckConsoleReview                 // guarded by mu; one exact RAM receipt
	autoDNSConsoleTestSource  autoDNSDiscoveryReader                  // test-only injection, not configurable
	autoDNSConsoleTestTimer   func(time.Duration, func()) *time.Timer // test-only, not configurable
	autoDNSConsoleCancelled   *ddnsCheckConsoleTimer                  // guarded by mu
	autoDNSConsoleFailed      *ddnsCheckConsoleTimer                  // guarded by mu
	autoDNSConsoleTimer       *ddnsCheckConsoleTimer                  // guarded by mu
	autoDNSReservedCandidates [2]*autoDDNSReservedRun                 // guarded by mu
	autoDNSRearmReviews       [8]*autoDNSRearmPending                 // guarded by mu
	autoDNSRearmLeases        [8]*autoDNSRearmLease                   // guarded by mu
	enrolledFolderControl     sync.Mutex
	// setupMediaRoot is the user-files directory the first owner's setup
	// enrolls; empty when the deployment mounts none.
	setupMediaRoot        string
	cloudflareDNS         *cloudflareDNSController
	mcp                   *mcpGrantStore
	localAI               *localAIController
	cloudAI               *cloudAIController
	acme                  *acmeManagementController
	terminal              *terminalController
	frontendDeviceRuntime atomic.Pointer[frontendDeviceGate]
	frontendDeviceUnknown bool
	deviceIdentity        *deviceIdentityRuntime
	deviceIdentityWorkers sync.WaitGroup

	passkeys           *passkey.Manager
	passkeyConfig      passkey.Config
	passkeyAttempts    map[string]passkeyAttempt
	passkeyPlans       map[string]*passkeyApproval
	passkeySessions    map[*principalAuthority]string
	passkeyWorkers     sync.WaitGroup
	cloudflared        *cloudflaredController
	cloudflaredWorkers sync.WaitGroup
	wafLedger          *wafLedger
	wafLedgerSync      func(*os.File) error
	wafRestartLocked   map[string]bool
	wafPreparing       map[string]*waf.Engine
	wafStages          map[string]wafStage
	wafApprovals       map[string]wafApproval
	wafCompiling       int
	wafWorkers         sync.WaitGroup
	oidcCredentials    oidcauth.CredentialResolver
	oidcRoots          *x509.CertPool // in-process TLS trust; nil uses system roots
	oidcClients        map[string]*oidcRuntime
	oidcAttempts       map[*oidcAttempt]struct{}
	oidcPlans          map[string]*oidcApproval
	oidcSessions       map[*principalAuthority]oidcSessionSource
	oidcWorkers        sync.WaitGroup
	dlna               *dlnaController
	rclone             *RcloneController
	rcloneOpening      bool
	rcloneWorkers      sync.WaitGroup
	docker             *dockerController
	// Trusted native resource factory; never configuration or HTTP input.
	webdavCreate                          func(*os.Root, string, webdavservice.Limits) (*webdavservice.PrivateResources, error)
	webdavResources                       map[string]*webdavservice.PrivateResources
	webdavInitializationPlans             map[string]webdavInitializationApproval
	webdavInitializationWorkers           sync.WaitGroup
	webdavWorkers                         sync.WaitGroup
	storageCapacity                       storageCapacitySource
	storageCapacityActive                 bool
	storageCapacityAdmitted               bool
	storageCapacityLastAdmission          time.Time
	storageCapacityWorkers                sync.WaitGroup
	bulkStops                             map[string]*bulkStopBatch
	bulkStopActive                        string
	bulkStopWorkers                       sync.WaitGroup
	fileOpen                              func(string) (filebrowser.Storage, error)
	fileBrowser                           *filebrowser.Store
	fileBrowserOpening, fileBrowserFailed bool
	fileBrowserWorkers                    sync.WaitGroup
	fileAccesses                          map[*fileAccess]struct{}
	fileAccessWorkers                     sync.WaitGroup
	fileInitializationPlans               map[string]fileInitializationApproval
	freshFolderReviews                    map[*initialFolderOwnerReview]string
	freshFolderFlight                     *initialFolderOwnerFlight
	fileInitializationWorkers             sync.WaitGroup
	fileCreate                            func(string) (filebrowser.Storage, error)
	wolAdapter                            wolwire.Adapter
	wolActive                             map[string]*wolRun
	wolWorkers                            sync.WaitGroup
	wolStages                             map[string]wolStage
	businessAuthRuntimes                  map[string]*businessAuthRuntime
	businessAuthStages                    map[string]*businessAuthStage
	businessAuthStagePending              map[*principalAuthority]int
	iconLibrary                           *iconlibrary.Store
	backendDNSPreflights                  map[string]context.CancelFunc
	backendDNSPreflightWorkers            sync.WaitGroup
	backendDNSFences                      map[string]*backendDNSFence
	backendDNSBudget                      chan struct{}
	ftp                                   *ftpController
	frontendTLSProvider                   *frontendTLSProvider
	frontendManualEnabled                 bool
	frontendManualApproval                *frontendManualApproval
	frontendFileApproval                  *frontendFileSourceApproval
	nativeSharedTLS                       *nativeSharedTLS
	composePair                           *composePairManager
	managedTLSReceiver                    *managedTLSReceiver
	managedFrontendTLSReceiver            *managedTLSReceiver
	managedTLSSender                      *managedTLSSender
	frontendTLSStages                     map[string]frontendTLSStage
	frontendTLSApprovals                  map[string]frontendTLSApproval
	stunActive                            map[string]*stunRun
	stunWorkers                           sync.WaitGroup

	serviceConfigExportBudget chan struct{}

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
	basePolicy             *identity.PasswordPolicy
	settings               Settings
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
	return OpenWithWOLAdapter(path, options, wolwire.NewSystemAdapter())
}

// OpenWithWOLAdapter injects an in-process transport at construction only.
// No configuration, HTTP or environment selector can replace the adapter.
func OpenWithWOLAdapter(path string, options OpenOptions, adapter wolwire.Adapter) (*Gateway, error) {
	if adapter == nil {
		return nil, fail("wol_invalid")
	}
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
	if _, e = inspectFileCompanion(path, s); e != nil {
		lock.Close()
		return nil, e
	}
	for _, spec := range s.Services {
		if e := (&Gateway{managementHost: managementHost, managementPort: managementPort, managementNetwork: managementNetwork}).backendDNSManagement(spec); e != nil {
			lock.Close()
			return nil, e
		}
		if spec.Network != nil || grpcPrivateScope(spec) {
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
	if options.DockerManager != nil && !dockerManagerOwnerValid(options.DockerManager, s.Identity) {
		lock.Close()
		return nil, fail("docker_owner_required")
	}
	if options.StartupCheck != nil {
		mode := "setup"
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
	// Inert auto evidence recovery is durable before constructing any Gateway.
	// This does not rearm grants or initialize an automatic network worker.
	s, e = recoverAutoDNSForOpen(s, time.Now(), fileStateWriter{path})
	if e != nil {
		lock.Close()
		return nil, e
	}
	ledger, e := loadWAFLedger(path, s)
	if e != nil {
		lock.Close()
		return nil, e
	}
	reserveWAFIntentVersion(&s)
	s.WriteBlocked = false
	g := &Gateway{oidcCredentials: options.OIDCCredentials, wolAdapter: adapter, wolActive: map[string]*wolRun{}, wolStages: map[string]wolStage{}, managementHost: managementHost, managementPort: managementPort, accountPolicy: options.PasswordPolicy, ddnsReadBudget: make(chan struct{}, 2), certificateBudget: make(chan struct{}, 2), signerPairBudget: make(chan struct{}, 2), signerReferenceBudget: make(chan struct{}, 2), signerReferenceStages: map[string]*signerReferenceStage{}, ipdbPlans: map[string]*ipDatabase{}, ipdbActive: map[string]*ipDatabase{}, ipdbBudget: make(chan struct{}, 2), ipdbReadBudget: make(chan struct{}, 64), auditBudget: make(chan struct{}, 4), exportBudget: make(chan struct{}, 2), serviceConfigExportBudget: make(chan struct{}, 2), auditKey: sha256.Sum256([]byte(NewID())), connectionBudget: make(chan struct{}, 128), writer: fileStateWriter{path}, lock: lock, path: path, state: s, plans: map[string]Plan{}, forwards: map[string]*forward{}, runtime: map[string]string{}, now: time.Now}
	g.basePolicy = options.PasswordPolicy
	g.setupMediaRoot = options.SetupMediaRoot
	g.settings = loadSettings(filepath.Dir(g.path), g.basePolicy)
	g.accountPolicy = g.policyForSettings()
	deviceGate, err := compileFrontendDeviceGate(s.FrontendDevices)
	if err != nil {
		lock.Close()
		return nil, err
	}
	g.frontendDeviceRuntime.Store(deviceGate)
	g.wafLedger = ledger
	g.wafRestartLocked = map[string]bool{}
	if ledger != nil {
		for _, r := range ledger.Entries {
			g.wafRestartLocked[r.Service] = true
		}
	}
	if options.OIDCTrustRoots != nil {
		g.oidcRoots = options.OIDCTrustRoots.Clone()
	}
	g.initDLNA()
	g.accessLogs, e = openAccessLog(path + ".access.json")
	if e != nil {
		g.dlna.cancel()
		g.dlna.workers.Wait()
		if ledger != nil && ledger.file != nil {
			ledger.file.Close()
		}
		lock.Close()
		return nil, e
	}
	// A ready companion is opened before listeners/startup saves and outside
	// identity locks, so retained intents are fenced in the first capability.
	if s.PrivateFiles != nil && s.PrivateFiles.Phase == "ready" {
		if _, e = g.currentFileBrowser(); e != nil {
			g.Close()
			return nil, e
		}
	}
	if e = g.openWebDAVResources(); e != nil {
		g.Close()
		return nil, e
	}
	g.scheduler = newScheduler(path + ".schedules.json")
	if e = g.initFTP(); e != nil {
		g.Close()
		return nil, e
	}
	if options.DockerManager != nil {
		if e = g.ConfigureDocker(options.DockerManager); e != nil {
			g.Close()
			return nil, e
		}
	}
	g.privateNetworkBlocked = options.PrivateNetworkBlocked
	g.managementNetwork = managementNetwork
	for i := range g.state.Jobs {
		if g.state.Jobs[i].Status == "running" {
			g.state.Jobs[i].Status = "unknown"
			g.state.Jobs[i].Code = "interrupted"
			recoveredAt := g.now()
			if g.state.Jobs[i].CloudflareDNS != nil {
				recoveredAt = recoveredAt.UTC()
			}
			g.state.Audit = append(g.state.Audit, Audit{CloudflareDNS: copyCloudflareDNSIntent(g.state.Jobs[i].CloudflareDNS), JobID: g.state.Jobs[i].ID, Actor: g.state.Jobs[i].Actor, Action: "recovery", Digest: g.state.Jobs[i].Digest, Status: "unknown", At: recoveredAt, Service: g.state.Jobs[i].Service})
		}
	}
	if stateHasCloudflareDNS(g.state) {
		if e = validateCloudflareDNSEvidenceState(g.state); e != nil {
			g.Close()
			return nil, e
		}
		raw, err := json.Marshal(g.state)
		if err != nil || len(raw) > stateMaxBytes {
			g.Close()
			return nil, fail("storage_limit")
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
		if s.Kind == "wol" {
			g.runtime[s.Name] = "wol_configured"
			continue
		}
		if s.Kind == "stun" {
			g.runtime[s.Name] = "stun_configured"
			continue
		}
		if s.Kind == "ddns" {
			g.runtime[s.Name] = desiredRuntime(s)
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
	g.openIconLibrary()
	g.startScheduler()
	// Acquire only at final success: earlier construction failures own no capacity FD.
	// Failure of this diagnostic never changes original startup success.
	if directory, err := filepath.Abs(filepath.Dir(g.path)); err == nil {
		g.storageCapacity = openStorageCapacitySource(directory)
	} else {
		g.storageCapacity = failedStorageCapacitySource{capacityObservationFailed}
	}
	if options.LocalAI != nil {
		g.initLocalAI(options.LocalAI)
	}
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
	clear(g.autoDNSReservedCandidates[:])
	g.autoDNSConsoleReview = nil
	g.autoDNSConsoleDiscarded = nil
	g.autoDNSConsoleFailed = nil
	g.autoDNSConsoleCancelled = nil
	if g.autoDNSConsoleTimer != nil {
		g.autoDNSConsoleTimer.timer.Stop()
		g.autoDNSConsoleTimer = nil
	}
	g.pruneCloudflareDNSLocked()
	g.closeManagedTLSReceiverLocked()
	g.closeComposePairLocked()
	g.closeManagedTLSSenderLocked()
	g.closeLocalAILocked()
	g.closeCloudAILocked()
	if g.acme != nil {
		g.acme.installation.Close()
		clear(g.acme.plans)
	}
	g.closeDockerLocked()
	g.closeTerminalLocked()
	g.closeDeviceIdentityLocked()
	g.cancelCloudflaredLocked()
	g.closeOIDCLocked()
	clear(g.passkeyAttempts)
	for _, a := range g.passkeyPlans {
		if g.accountIntents != nil {
			g.accountIntents.Drop(a.reference)
		}
	}
	clear(g.passkeyPlans)
	g.cancelDLNALocked()
	g.cancelFTPLocked()
	g.invalidateFileAccessLocked() // synchronously cancels captured Rclone source authority
	g.clearWAFStagesLocked()
	g.closeDone = make(chan struct{})
	done := g.closeDone
	for _, b := range g.bulkStops {
		if b.status.State == "prepared" || b.status.State == "running" {
			b.status.CancelRequested = true
		}
		if b.status.State == "prepared" {
			g.finishBulkStopLocked(b, "cancelled", "closed")
		}
	}
	g.mu.Unlock()
	g.joinLocalAI()
	g.joinCloudAI()
	if g.cloudflareDNS != nil {
		g.cloudflareDNS.workers.Wait()
	}
	if g.dlna != nil {
		g.dlna.workers.Wait()
	}
	g.closeFTPResources()
	if g.docker != nil {
		g.docker.workers.Wait()
		_ = g.docker.manager.Close(context.Background())
	}
	if g.terminal != nil {
		g.terminal.workers.Wait()
	}
	// Registration shares the closed lock; no Add can race this Wait. Do not
	// close a descriptor borrowed by a synchronous, non-cancellable native probe.
	g.cloudflaredWorkers.Wait()
	if g.cloudflared != nil {
		g.cloudflared.component.Close(context.Background())
	}
	g.oidcWorkers.Wait()
	g.deviceIdentityWorkers.Wait()
	g.passkeyWorkers.Wait()
	if g.passkeys != nil {
		g.passkeys.Close()
	}
	g.wafWorkers.Wait()
	g.storageCapacityWorkers.Wait()
	if g.storageCapacity != nil {
		_ = g.storageCapacity.Close()
	}
	g.bulkStopWorkers.Wait()
	if g.nativeSharedTLS != nil {
		g.nativeSharedTLS.close()
	}
	g.mu.Lock()

	g.invalidateFileAccessLocked()
	rclone := g.rclone
	files := g.fileBrowser
	g.fileBrowser = nil
	for _, b := range g.businessAuthRuntimes {
		b.close()
	}
	clear(g.businessAuthStages)
	if g.iconLibrary != nil {
		_ = g.iconLibrary.Close()
	}
	g.cancelAllBackendPreflightsLocked()
	if g.frontendTLSProvider != nil {
		g.frontendTLSProvider.close()
	}
	g.cancelAllSTUNLocked("stun_cancelled")
	g.cancelAllWOLLocked("wol_cancelled")
	clear(g.wolStages)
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
	if rclone != nil {
		rclone.Close()
	}
	g.rcloneWorkers.Wait()
	if g.scheduler != nil {
		g.scheduler.waitClose()
	}
	g.webdavInitializationWorkers.Wait()
	g.closeWebDAVResources()
	g.fileInitializationWorkers.Wait()
	g.fileBrowserWorkers.Wait()
	if files != nil {
		_ = files.Close()
	}
	g.fileAccessWorkers.Wait()
	g.stunWorkers.Wait()
	g.wolWorkers.Wait()
	g.backendDNSPreflightWorkers.Wait()
	if g.wafLedger != nil && g.wafLedger.file != nil {
		_ = g.wafLedger.file.Close()
	}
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
	if s.Kind == "webdav" || s.WebDAV != nil {
		return validateWebDAVSpec(s)
	}
	if s.Kind == "grpc" {
		return validateGRPCSpec(s)
	}
	if s.GRPC != nil {
		return fail("grpc_policy_invalid")
	}
	if e := validateTCPPolicy(s); e != nil {
		return e
	}
	if e := validateHTTPText(s); e != nil {
		return e
	}
	if e := validateWOL(s); e != nil {
		return e
	}
	if s.Kind == "wol" {
		return nil
	}
	if e := validateHTTPTransfer(s); e != nil {
		return e
	}
	if e := validateBusinessAuthPolicy(s); e != nil {
		return e
	}
	if e := validateStaticSitePolicy(s); e != nil {
		return e
	}
	if e := validateBackendPool(s); e != nil {
		return e
	}
	if e := validateBackendDNS(s); e != nil {
		return e
	}
	if e := validateHTTPPlaintext(s); e != nil {
		return e
	}
	if s.FrontendProtocol != "" && (s.FrontendProtocol != "https" || !isHTTPService(s)) {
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
		if s.CloudflareDNS != nil {
			return validateCloudflareDNSSpec(s)
		}
		return validateDDNS(s)
	}
	if s.DDNS != nil || s.CloudflareDNS != nil {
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
	listenOK := endpoint(s.Listen)
	if isPortForward(s) {
		listenOK = forwardingLoopbackEndpoint(s.Listen)
	}
	if !namePattern.MatchString(s.Name) || s.Network == nil && !listenOK {
		return fail("invalid_spec")
	}
	if s.Kind == "static" {
		if !namePattern.MatchString(s.Site) || s.Target != "" || s.UpstreamScheme != "" || s.TLSRootPEM != "" || s.TLSServerName != "" || (s.SiteDigest != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s.SiteDigest)) {
			return fail("invalid_site")
		}
		return nil
	}
	if isHTTPText(s) {
		return nil
	}
	target, _, targetOK := targetEndpoint(s)
	if s.Site != "" || s.SiteDigest != "" || s.Network == nil && (!targetOK || (!loopbackBackend(target) || serviceKind(s) != "http" && !isPortForward(s) && target.Is6())) || s.Listen == s.Target {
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
	s.FileBrowser = g.fileBrowserCapabilityLocked(p)
	if g.state.Identity != nil {
		s.IdentityVersion = g.state.Identity.Version()
	}
	s.Runtime = map[string]string{}
	s.HTTPDiagnostics = map[string]HTTPDiagnostic{}
	s.ForwardingDiagnostics = map[string]ForwardingDiagnostic{}
	for name, f := range g.forwards {
		if f.kind == "tcp" || f.kind == "udp" {
			if d := f.forwardingObservation(); d != nil {
				s.ForwardingDiagnostics[name] = d.snapshot()
			}
		}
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
	for _, spec := range g.state.Services {
		if spec.Enabled && spec.HTTPAuth != nil {
			b := g.businessAuthRuntimes[spec.Name]
			if b == nil || b.ctx.Err() != nil || !g.businessBindingLiveLocked(b) {
				s.Runtime[spec.Name] = "business_auth_locked"
				s.AppliedVersion = 0
			}
		}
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
	return g.previewOperationAuth(p, s, database, restore, operation, "")
}
func (g *Gateway) previewOperationAuth(p Principal, s Spec, database *ipDatabase, restore *objectRestoreApproval, operation, stageID string) (Plan, error) {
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
	g.mu.Lock()
	ownerError := g.wolConfigurationOwnerLocked(p, s)
	if ownerError == nil {
		ownerError = g.cloudflareDNSConfigurationOwnerLocked(p, s)
	}
	g.mu.Unlock()
	if ownerError != nil {
		return Plan{}, ownerError
	}
	s = copySpec(s)
	if e := validateHTTPText(s); e != nil {
		return Plan{}, e
	}
	if s.Kind == "wol" && s.WOL != nil {
		c, e := normalizeWOL(*s.WOL)
		if e != nil {
			return Plan{}, e
		}
		s.WOL = &c
	}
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
	if isHTTPService(s) && s.HTTPHost != "" {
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
	if e := g.webdavConfigurationLocked(p, s); e != nil {
		return Plan{}, e
	}
	if e := g.grpcConfigurationOwnerLocked(p, s); e != nil {
		return Plan{}, e
	}
	if e := g.cloudflareDNSConfigurationOwnerLocked(p, s); e != nil {
		return Plan{}, e
	}
	if (isHTTPText(s) || s.Kind == "grpc") && g.state.Identity == nil {
		return Plan{}, fail("identity_uninitialized")
	}
	businessAuthUserCount := 0
	if s.HTTPAuth != nil {
		if e := g.businessAuthOwnerLocked(p); e != nil {
			return Plan{}, e
		}
		if s.Enabled {
			stage, e := g.businessAuthStageLocked(p, stageID, s.Name)
			if e != nil {
				return Plan{}, e
			}
			if e := g.webdavReaderSecretsLocked(s, stage); e != nil {
				return Plan{}, e
			}
			businessAuthUserCount = len(stage.users)
			if businessAuthUserCount < 1 || businessAuthUserCount > 8 {
				return Plan{}, fail("approval_binding")
			}
		}
	}
	if hasRebuildFeatures(configServices(g.state.Services, s)) && g.state.Identity == nil {
		return Plan{}, fail("identity_uninitialized")
	}
	if domainError != nil && !g.unchangedDomainLocked(s) {
		return Plan{}, domainError
	}
	if isHTTPService(s) && s.HTTPHost != "" {
		host, _, _ := net.SplitHostPort(s.HTTPHost)
		if (host == g.managementHost || isWildcardDomain(host) && domainPatternRank(g.managementHost, host) > 0) && (s.Enabled || !g.unchangedDomainLocked(s)) {
			return Plan{}, fail("invalid_http_host_policy")
		}
	}
	if host, _, _ := net.SplitHostPort(s.HTTPHost); isWildcardDomain(host) && g.state.Identity == nil {
		return Plan{}, fail("identity_uninitialized")
	}
	if e := g.wafSpecLocked(s); e != nil {
		return Plan{}, e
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
	if operation == "" && g.wolConfigurationRequiredLocked(s) {
		operation = "wol.configure"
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
		if old.Name == s.Name && grpcChangeRequiresStop(old, s) {
			return Plan{}, fail("grpc_change_requires_stop")
		}
		if old.Name == s.Name && old.Enabled && s.Enabled && (old.HTTPAuth != nil || s.HTTPAuth != nil) && digest(old) != digest(s) {
			return Plan{}, fail("business_auth_change_requires_stop")
		}
	}
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.Enabled && s.Enabled && (networkChanged(old, s) || !sameBackendPool(old, s)) {
			return Plan{}, fail("network_change_requires_stop")
		}
	}
	if e := g.tcpPolicyChangeLocked(s); e != nil {
		return Plan{}, e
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
	// A replacement does not insert a service. Only an exact original-spec
	// disable can borrow history after ordinary snapshots have filled.
	exists := false
	for _, old := range g.state.Services {
		if old.Name == s.Name {
			exists = true
			break
		}
	}
	exactStop := false
	if restore == nil {
		if after, ok := g.exactStopLocked(s, operation); ok {
			s, exactStop = after, true
		}
	}
	if len(g.plans) >= 256 || len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 || !observationOperation(operation) && (g.state.Version >= configurationMaxVersion || len(g.state.Services) >= 128 && !exists || len(g.state.Snapshots) >= ordinarySnapshotLimit && (!exactStop || len(g.state.Snapshots) >= stopSnapshotLimit)) {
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
		if e := validateStaticPolicySnapshot(snapshot, s.StaticPolicy); e != nil {
			return Plan{}, e
		}
		s.SiteDigest = snapshot.digest
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && webdavChangeRequiresStop(v, s) {
			return Plan{}, fail("webdav_change_requires_stop")
		}
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && v.Kind != s.Kind && (v.Kind == "ddns" || s.Kind == "ddns") {
			return Plan{}, fail("ddns_kind_conflict")
		}
		if v.Name == s.Name && v.Kind != s.Kind && (v.Kind == "certificate" || s.Kind == "certificate") {
			return Plan{}, fail("certificate_kind_conflict")
		}
		if v.Name == s.Name && v.Enabled && s.Enabled && v.Kind == "static" && s.Kind == "static" && digest(v) != digest(s) {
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
	if s.Kind != "webdav" && s.Kind != "grpc" && !hasBackendAuthority(s) && s.Network == nil && s.Enabled && s.Kind != "static" && !isHTTPText(s) && !isPassive(s) && httpAction(s) != "redirect" {
		if e := preflightTarget(s); e != nil {
			return Plan{}, e
		}
	}

	plan := Plan{BusinessAuthUserCount: businessAuthUserCount, businessAuthStage: stageID, BackendDNS: dnsObservation, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, Operation: operation, ID: NewID(), Actor: p.Actor, Session: p.Session, Version: g.state.Version, After: s, Expires: g.now().Add(2 * time.Minute), Digest: digest(s)}
	if isHTTPService(s) && s.HTTPHost != "" {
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
	if e := g.wolConfigurationOwnerLocked(p, plan.After); e != nil {
		return e
	}
	delete(g.businessAuthStages, plan.businessAuthStage)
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
			if j.Operation == cloudflareDNSUpdateOperation || j.Operation == wolSendOperation || j.Operation == stunProbeOperation || j.Operation == frontendTLSOperation || j.Operation == wafOperation {
				return Job{}, fail("typed_operation_required")
			}
			if !auditAccess(p, j.Service) {
				return Job{}, fail("forbidden")
			}
			if e := g.wolHistoricalOwnerLocked(p, j); e != nil {
				return Job{}, e
			}
			if e := g.cloudflareDNSHistoricalOwnerLocked(p, j); e != nil {
				return Job{}, e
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
			if plan.businessAuthStage != "" || plan.Digest != j.Digest || plan.Operation != j.Operation || plan.RestoreVersion != j.RestoreVersion {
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
	return g.executePlanLocked(p, plan, key, index)
}

// Caller owns g.mu. Private batch children never enter the public plan registry.
func (g *Gateway) executePlanLocked(p Principal, plan Plan, key, index string) (Job, error) {
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	// A legacy/misclassified RAM plan must not persist a fixture running receipt
	// for another provider, even if its caller and ordinary config are valid.
	if plan.Operation == cloudflareDNSUpdateOperation {
		return Job{}, fail("cloudflare_dns_confirmation_required")
	}
	if plan.Operation == ddnsSyncOperation && !isDDNSFixtureSpec(plan.After) {
		return Job{}, fail("ddns_unavailable")
	}

	g.refreshRuntimeLocked()
	if g.closed {
		return Job{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	if len(key) < 3 || len(key) > 128 || index != p.Actor+":"+key {
		return Job{}, fail("invalid_key")
	}
	if _, exists := g.state.Keys[index]; exists {
		return Job{}, fail("idempotency_conflict")
	}
	id := plan.ID

	if plan.Operation == wolSendOperation || plan.Operation == stunProbeOperation || plan.Operation == frontendTLSOperation || plan.Operation == wafOperation {
		return Job{}, fail("typed_operation_required")
	}
	if !auditAccess(p, plan.After.Name) {
		return Job{}, fail("forbidden")
	}
	if e := g.webdavConfigurationLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := g.grpcConfigurationOwnerLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := g.cloudflareDNSConfigurationOwnerLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if (isHTTPText(plan.After) || plan.After.Kind == "grpc") && g.state.Identity == nil {
		return Job{}, fail("identity_uninitialized")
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
	for _, before := range g.state.Services {
		if before.Name == plan.After.Name && webdavChangeRequiresStop(before, plan.After) {
			return Job{}, fail("webdav_change_requires_stop")
		}
	}
	if plan.After.Kind == "grpc" || hasGRPCServices(g.state.Services) {
		for _, old := range g.state.Services {
			if old.Name == plan.After.Name && grpcChangeRequiresStop(old, plan.After) {
				return Job{}, fail("grpc_change_requires_stop")
			}
		}
		if e := validateServices(configServices(g.state.Services, plan.After)); e != nil {
			return Job{}, e
		}
		if e := validatePrivateManagementChains(configServices(g.state.Services, plan.After), g.managementPort); e != nil {
			return Job{}, e
		}
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
	}
	if plan.Operation == "wol.configure" || observationOperation(plan.Operation) || plan.After.Network != nil || hasBackendAuthority(plan.After) {
		// A sync or failed private preflight may not increment config version.
		// Durable job identity, not an ephemeral plan deletion or caller key,
		// makes the approval single-use, including verified unknown outcomes.
		for _, old := range g.state.Jobs {
			if old.PlanID == plan.ID {
				return Job{}, fail("approval_consumed")
			}
		}
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 {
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
	reserveStop := false
	if !observationOperation(plan.Operation) {
		if g.state.Version >= configurationMaxVersion {
			return Job{}, fail("capacity")
		}
		if len(g.state.Snapshots) >= ordinarySnapshotLimit {
			after, ok := g.exactStopLocked(plan.After, plan.Operation)
			if !ok || plan.RestoreVersion != 0 || plan.Before == nil || digest(after) != plan.Digest || len(g.state.Snapshots) >= stopSnapshotLimit {
				return Job{}, fail("capacity")
			}
			before := copySpec(after)
			before.Enabled = true
			if digest(before) != digest(*plan.Before) {
				return Job{}, fail("config_conflict")
			}
			plan.After, reserveStop = after, true
		}
	}
	if e := g.backendDNSPlanActivationLocked(plan, ""); e != nil {
		return Job{}, e
	}
	if plan.After.Kind == "ddns" && g.ddnsUnknownLocked(plan.After.Name) {
		return Job{}, fail("ddns_reconcile_required")
	}
	var authStage *businessAuthStage
	if plan.After.HTTPAuth != nil && plan.After.Enabled {
		var e error
		authStage, e = g.businessAuthStageLocked(p, plan.businessAuthStage, plan.After.Name)
		if e != nil {
			return Job{}, e
		}
	}
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		return Job{}, e
	}
	j := Job{Operation: plan.Operation, RestoreVersion: plan.RestoreVersion, Service: plan.After.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now(), Version: g.state.Version + 1}
	if plan.Operation == ddnsSyncOperation {
		j.Version = g.state.Version
	}
	if reserveStop {
		return g.executeReserveStopLocked(p, plan, j, index)
	}
	if e := g.operationCapacity(plan, j, index); e != nil {
		return Job{}, e
	}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	raiseStateFeatureSchema(&next)
	if e := g.writer.Save(next); e != nil {
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		// An intent has been durably saved. Fence this replacement's old
		// authority just as at the later save boundaries; pre-write validation
		// failures above remain side-effect free.
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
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
				return g.finishFailure(j, plan, "ipdb_storage")
			}
		}
		if database == nil && plan.After.Enabled {
			var e error
			database, e = g.loadIPDatabase(plan.After)
			if e != nil {
				return g.finishFailure(j, plan, "ipdb_unavailable")
			}
		}
	}
	if plan.After.Kind != "webdav" && plan.After.Kind != "grpc" && plan.After.Kind != "static" && !isHTTPText(plan.After) && (plan.After.Network != nil || hasBackendAuthority(plan.After)) && plan.After.Enabled && httpAction(plan.After) != "redirect" {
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
			return g.finishFailure(j, plan, e.Error())
		}
	}
	if e := g.backendDNSPlanActivationLocked(plan, j.ID); e != nil {
		return g.finishFailure(j, plan, e.Error())
	}
	var added *forward
	old := g.forwards[plan.After.Name]
	if !isPassive(plan.After) && plan.After.Enabled && !(hasBackendAuthority(plan.After) && plan.Before != nil && plan.Before.Enabled) && (old == nil || old.address() != plan.After.Listen || !old.healthy()) {
		var e error
		added, e = g.prepareForward(plan.After, hasBackendAuthority(plan.After) && (plan.Before == nil || !plan.Before.Enabled))
		if e != nil {
			if plan.After.Kind == "static" {
				if problem, ok := e.(*Error); ok {
					return g.finishFailure(j, plan, problem.Code)
				}
			}
			return g.finishFailure(j, plan, "listen_failed")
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
	raiseStateFeatureSchema(&next)
	webdavRetireMissingSubjects(&next, plan.After, authStage)
	next.Version++
	// Persist desired state and running job before touching active configuration.
	if e := g.writer.Save(next); e != nil {
		if added != nil {
			added.close()
		}
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		if added != nil {
			added.close()
		}
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
	g.cancelInvalidBackendPreflightsLocked()
	if !plan.After.Enabled {
		delete(g.backendDNSFences, plan.After.Name)
	}
	g.cancelSTUNServiceLocked(plan.After.Name, "stun_config_changed")
	g.cancelWOLServiceLocked(plan.After.Name, "wol_config_changed")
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
	if plan.Operation == "wol.configure" || plan.Operation == "ipdb.restore" || plan.Operation == "certificate.restore" {
		action = plan.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: p.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: plan.After.Name})
	if e := g.writer.Save(next); e != nil {
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
	g.commitBusinessAuthLocked(p, plan.After, authStage)
	g.refreshBusinessAuthLocked()
	g.cancelInvalidBackendPreflightsLocked()
	return cloneJob(j), nil
}
func (g *Gateway) finishFailure(j Job, plan Plan, code string) (Job, error) {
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
	if j.Operation == "wol.configure" || j.Operation == "ipdb.restore" || j.Operation == "certificate.restore" {
		action = j.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: j.Service})
	if g.writer.Save(next) != nil {
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	g.cancelInvalidBackendPreflightsLocked()
	return cloneJob(j), nil
}

// fence preserves observed intent but prohibits new mutations after an ambiguous disk result.
// Only a subsequent Open can reload persisted state and reconcile listener reality.
func (g *Gateway) fence(next diskState, requested ...Spec) {
	// Freeze affected runtime evidence before either listener fence deletes it.
	requested = g.httpTransferFenceEvidenceLocked(g.state.Services, next.Services, requested)
	g.fenceBusinessAuthListenersLocked(g.state.Services, next.Services, requested)
	g.fenceHTTPTransferListenersLocked(g.state.Services, next.Services, requested)
	previousJobs := make(map[string]Job, len(g.state.Jobs))
	for _, job := range g.state.Jobs {
		previousJobs[job.ID] = job
	}
	g.cancelAllSTUNLocked("stun_cancelled")
	g.cancelAllWOLLocked("wol_cancelled")
	clear(g.wolStages)
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	g.cancelInvalidBackendPreflightsLocked()
	g.state.WriteBlocked = true
	if g.nativeSharedTLS != nil {
		g.nativeSharedTLS.cancel()
	}
	g.invalidateFileAccessLocked()
	g.refreshBusinessAuthLocked()
	g.cancelAllBackendPreflightsLocked()
	for _, s := range g.state.Services {
		if hasBackendAuthority(s) {
			g.backendDNSFenceLocked(s.Name).block(&BackendDNSDiagnostic{Code: "backend_dns_requires_stop"})
		}
	}
	for name, f := range g.forwards {
		if f.grpc != nil || f.waf.Load() != nil || hasBackendAuthority(f.spec) {
			f.close()
			delete(g.forwards, name)
			g.runtime[name] = "failed"
		}
	}
	for i := range g.state.Jobs {
		job := g.state.Jobs[i]
		previous, existed := previousJobs[job.ID]
		// A concurrent preflight may no longer own the last job. Only a new,
		// running, or changed outcome belongs to this uncertain state write.
		if job.Status == "running" || !existed || previous.Status == "running" || previous.Status != job.Status || previous.Code != job.Code {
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
	if s.Kind == "webdav" || s.Kind == "grpc" || s.Kind == "http" || s.Kind == "static" || s.Kind == "udp" || isPassive(s) {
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
	if s.Kind == "wol" && s.Enabled {
		return "wol_configured"
	}
	if !s.Enabled {
		return "stopped"
	}
	if s.Kind == "stun" {
		return "stun_configured"
	}
	if s.Kind == "ddns" {
		if s.CloudflareDNS != nil {
			return "ddns_cloudflare_locked"
		}
		return "ddns_fixture_configured"
	}
	if isPassive(s) {
		return "ready"
	}
	return "listening"
}

func copySpec(s Spec) Spec {
	if s.CloudflareDNS != nil {
		c := *s.CloudflareDNS
		s.CloudflareDNS = &c
	}
	if s.WebDAV != nil {
		c := *s.WebDAV
		s.WebDAV = &c
	}
	s.GRPC = copyGRPCPolicy(s.GRPC)
	if s.WOL != nil {
		c := *s.WOL
		s.WOL = &c
	}
	s.HTTPText = copyHTTPText(s.HTTPText)
	s.HTTPTransfer = copyHTTPTransfer(s.HTTPTransfer)
	if s.HTTPAuth != nil {
		p := *s.HTTPAuth
		p.ExcludedPaths = append([]string(nil), p.ExcludedPaths...)
		s.HTTPAuth = &p
	}
	if s.StaticPolicy != nil {
		p := *s.StaticPolicy
		p.IndexFiles = append([]string(nil), p.IndexFiles...)
		s.StaticPolicy = &p
	}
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

// Reject configuration changes while both versions remain enabled if either is gRPC.
// An approved disable may also change configuration at ordinary capacity; the
// reserved stop path separately requires an exact stop.
func grpcChangeRequiresStop(before, after Spec) bool {
	return before.Enabled && after.Enabled && (before.Kind == "grpc" || after.Kind == "grpc") && digest(before) != digest(after)
}

// Password proofs alone cannot configure a gRPC listener. Both preview and
// execution require a currently issued owner session scoped to this service.
func (g *Gateway) grpcConfigurationOwnerLocked(p Principal, s Spec) error {
	required := s.Kind == "grpc"
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.Kind == "grpc" {
			required = true
		}
	}
	if !required {
		return nil
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	if p.Role != "owner" || !auditAccess(p, s.Name) || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("forbidden")
	}
	return nil
}

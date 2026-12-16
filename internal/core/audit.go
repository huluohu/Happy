package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

type AuditQuery struct {
	Cursor  string `json:"cursor,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	Service string `json:"service,omitempty"`
	Action  string `json:"action,omitempty"`
	Status  string `json:"status,omitempty"`
	From    string `json:"from,omitempty"`
	Until   string `json:"until,omitempty"`
}
type AuditEntry struct {
	MCPGrant *MCPGrantAudit `json:"mcpGrant,omitempty"`
	ID       string         `json:"id"`
	JobID    string         `json:"jobId"`
	Actor    string         `json:"actor"`
	Service  string         `json:"service"`
	Action   string         `json:"action"`
	Status   string         `json:"status"`
	At       time.Time      `json:"at"`
}
type AuditPage struct {
	Cursor     string       `json:"cursor"`
	Entries    []AuditEntry `json:"entries"`
	NextCursor string       `json:"nextCursor,omitempty"`
	SnapshotAt time.Time    `json:"snapshotAt"`
}
type AuditExport struct{ Filename, ContentType, Content string }

var auditActions = map[string]bool{cloudflareDNSUpdateOperation: true, mcpGrantCreateOperation: true, mcpGrantRevokeOperation: true, dockerStartOperation: true, dockerStopOperation: true, cloudflaredPrepareOperation: true, cloudflaredStartOperation: true, cloudflaredStopOperation: true, deviceApproveOperation: true, deviceRevokeOperation: true, terminalStartOperation: true, terminalStopOperation: true, terminalEndOperation: true, passkeyEnrollOperation: true, passkeyDeleteOperation: true, ftpStartOperation: true, ftpStopOperation: true, wafOperation: true, webdavInitializeOperation: true, webdavReaderGrantOperation: true, "webdav.configure": true, rcloneCopyOperation: true, dlnaStartOperation: true, dlnaStopOperation: true, oidcProviderOperation: true, oidcMappingOperation: true, "grpc.configure": true, fileInitializeOperation: true, wolSendOperation: true, "wol.configure": true, frontendTLSOperation: true, "stun.configure": true, stunProbeOperation: true, selectedSelfSessionsOperation: true, selectedAdminSessionsOperation: true, "identity.local_initialize": true, "identity.local_recover": true, "identity.local_resume": true, "identity.sessions.self": true, "identity.sessions.admin": true, "identity.scope": true, "identity.create": true, "identity.password": true, "identity.access": true, "identity.profile": true, "ddns.configure": true, "ddns.fixture_sync": true, "ddns.fixture_verify": true, "certificate.configure": true, "certificate.restore": true, "ipdb.restore": true, "ipdb.configure": true, "tcp.configure": true, "udp.configure": true, "http.configure": true, "static.configure": true, "service.configure": true, "recovery": true}
var auditStatuses = map[string]bool{"running": true, "succeeded": true, "failed": true, "unknown": true}

type auditCursor struct {
	Upper, Before int
	Version       uint64
	JobUpper      int
	At, Expires   time.Time
}

func auditAccess(p Principal, service string) bool {
	return p.Role == "owner" && !p.Scoped || service != "" && p.ServiceNames[service]
}
func auditFullAccess(p Principal) bool { return p.Role == "owner" && !p.Scoped }
func normalizeAudit(q AuditQuery) (AuditQuery, time.Time, time.Time, error) {
	if q.Limit == 0 {
		q.Limit = 25
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.Cursor) > 2048 || q.Service != "" && !namePattern.MatchString(q.Service) || q.Action != "" && !auditActions[q.Action] || q.Status != "" && !auditStatuses[q.Status] {
		return q, time.Time{}, time.Time{}, fail("invalid_audit_query")
	}
	var from, until time.Time
	for _, part := range []struct {
		value  *string
		parsed *time.Time
	}{{&q.From, &from}, {&q.Until, &until}} {
		if *part.value != "" {
			if len(*part.value) > 40 {
				return q, from, until, fail("invalid_audit_query")
			}
			value, e := time.Parse(time.RFC3339Nano, *part.value)
			if e != nil {
				return q, from, until, fail("invalid_audit_query")
			}
			*part.parsed = value.UTC()
			*part.value = value.UTC().Format(time.RFC3339Nano)
		}
	}
	if !from.IsZero() && !until.IsZero() && !from.Before(until) {
		return q, from, until, fail("invalid_audit_query")
	}
	return q, from, until, nil
}
func (g *Gateway) auditCipher() (cipher.AEAD, error) {
	block, e := aes.NewCipher(g.auditKey[:])
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func auditBinding(p Principal, q AuditQuery) []byte {
	q.Cursor = ""
	actor, session := sha256.Sum256([]byte(p.Actor)), sha256.Sum256([]byte(p.Session))
	b, _ := json.Marshal(struct {
		Actor, Session [32]byte
		Role           string
		Scoped         bool
		Services       map[string]bool
		Query          AuditQuery
	}{actor, session, p.Role, p.Scoped, p.ServiceNames, q})
	sum := sha256.Sum256(b)
	return sum[:]
}
func (g *Gateway) encodeAuditCursor(p Principal, q AuditQuery, c auditCursor) (string, error) {
	aead, e := g.auditCipher()
	if e != nil {
		return "", e
	}
	nonce := make([]byte, aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return "", e
	}
	plain, _ := json.Marshal(c)
	sealed := aead.Seal(nonce, nonce, plain, auditBinding(p, q))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}
func (g *Gateway) decodeAuditCursor(p Principal, q AuditQuery) (auditCursor, error) {
	var c auditCursor
	aead, e := g.auditCipher()
	if e != nil {
		return c, e
	}
	sealed, e := base64.RawURLEncoding.Strict().DecodeString(q.Cursor)
	if e != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return c, fail("invalid_audit_cursor")
	}
	plain, e := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], auditBinding(p, q))
	if e != nil || json.Unmarshal(plain, &c) != nil || c.Upper < 0 || c.Upper > len(g.state.Audit) || c.Before < 0 || c.Before > c.Upper || c.Version > g.state.Version || c.JobUpper < 0 || c.JobUpper > len(g.state.Jobs) {
		return c, fail("invalid_audit_cursor")
	}
	if !g.now().Before(c.Expires) {
		return c, fail("audit_cursor_expired")
	}
	return c, nil
}
func (g *Gateway) pseudonym(prefix, value string) string {
	mac := hmac.New(sha256.New, g.auditKey[:])
	mac.Write([]byte(prefix + "\x00" + value))
	return prefix + "-" + hex.EncodeToString(mac.Sum(nil)[:12])
}
func (g *Gateway) auditIndexesAtContext(ctx context.Context, version uint64, jobUpper int) (map[string]string, map[string]string, error) {
	digests, jobs := map[string]string{}, map[string]string{}
	add := func(s Spec) {
		if namePattern.MatchString(s.Name) {
			digests[digest(s)] = s.Name
		}
	}
	if g.state.Version <= version {
		for _, s := range g.state.Services {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			add(s)
		}
	}
	for _, snap := range g.state.Snapshots {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if snap.Version > version {
			continue
		}
		for _, s := range snap.Services {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			add(s)
		}
	}
	for _, j := range g.state.Jobs[:jobUpper] {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		service := j.Service
		if !namePattern.MatchString(service) {
			service = digests[j.Digest]
		}
		if proven := digests[j.Digest]; proven != "" && proven != service {
			continue
		}
		if namePattern.MatchString(service) {
			jobs[j.ID] = service
		}
	}
	return digests, jobs, nil
}
func (g *Gateway) auditIndexesAt(version uint64, jobUpper int) (map[string]string, map[string]string) {
	d, j, _ := g.auditIndexesAtContext(context.Background(), version, jobUpper)
	return d, j
}
func (g *Gateway) auditIndexes() (map[string]string, map[string]string) {
	return g.auditIndexesAt(g.state.Version, len(g.state.Jobs))
}
func auditService(a Audit, digests, jobs map[string]string) string {
	service := ""
	for _, candidate := range []string{a.Service, jobs[a.JobID], digests[a.Digest]} {
		if !namePattern.MatchString(candidate) {
			continue
		}
		if service != "" && candidate != service {
			return ""
		}
		service = candidate
	}
	return service
}
func (g *Gateway) projectAudit(a Audit, index int, service string) AuditEntry {
	action, status := a.Action, a.Status
	if !auditActions[action] {
		action = "redacted"
	}
	if !auditStatuses[status] {
		status = "redacted"
	}
	return AuditEntry{MCPGrant: mcpAuditCopy(a.MCPGrant), ID: g.pseudonym("event", strconv.Itoa(index)+":"+a.JobID), JobID: g.pseudonym("job", a.JobID), Actor: g.pseudonym("actor", a.Actor), Service: service, Action: action, Status: status, At: a.At.UTC()}
}
func (g *Gateway) QueryAudit(p Principal, q AuditQuery) (AuditPage, error) {
	if e := authorize(p, false); e != nil {
		return AuditPage{}, e
	}
	if len(p.Actor) > 256 || len(p.Session) > 256 || len(p.ServiceNames) > 128 {
		return AuditPage{}, fail("forbidden")
	}
	normalized, from, until, e := normalizeAudit(q)
	if e != nil {
		return AuditPage{}, e
	}
	q = normalized
	if q.Service != "" && !auditAccess(p, q.Service) {
		return AuditPage{}, fail("forbidden")
	}
	select {
	case g.auditBudget <- struct{}{}:
		defer func() { <-g.auditBudget }()
	default:
		return AuditPage{}, fail("audit_busy")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return AuditPage{}, e
	}
	if g.closed {
		return AuditPage{}, fail("closed")
	}
	if len(g.state.Audit) > 20000 {
		return AuditPage{}, fail("audit_capacity")
	}
	c := auditCursor{Version: g.state.Version, JobUpper: len(g.state.Jobs), Upper: len(g.state.Audit), Before: len(g.state.Audit), At: g.now().UTC(), Expires: g.now().Add(10 * time.Minute)}
	if q.Cursor != "" {
		c, e = g.decodeAuditCursor(p, q)
		if e != nil {
			return AuditPage{}, e
		}
	}
	page := AuditPage{Entries: []AuditEntry{}, SnapshotAt: c.At}
	page.Cursor, e = g.encodeAuditCursor(p, q, c)
	if e != nil {
		return AuditPage{}, e
	}
	digests, jobs := g.auditIndexesAt(c.Version, c.JobUpper)
	privateJobs := webdavPrivateAuditJobs(g.state.Jobs[:c.JobUpper])
	g.addDevicePrivateRevocationsLocked(privateJobs)
	ftpJobs := ftpPrivateAuditJobs(g.state.Jobs[:c.JobUpper])
	terminalJobs := terminalPrivateAuditJobs(g.state.Jobs[:c.JobUpper])
	dockerJobs := dockerPrivateAuditJobs(g.state.Jobs[:c.JobUpper])
	ownJobs := ownAccountJobs(p, g.state.Jobs[:c.JobUpper])
	last := c.Before
	for i := c.Before - 1; i >= 0; i-- {
		a := g.state.Audit[i]
		service := auditService(a, digests, jobs)
		if mcpOperation(a.Action) && !auditFullAccess(p) || !webdavPrivateAuditAllowed(p, a, privateJobs) || !ftpPrivateAuditAllowed(p, a, ftpJobs) || !terminalPrivateAuditAllowed(p, a, terminalJobs) || !dockerPrivateAuditAllowed(p, a, dockerJobs) || (!auditAccess(p, service) && !ownAccountAudit(p, a, ownJobs)) || q.Service != "" && q.Service != service || q.Action != "" && q.Action != a.Action || q.Status != "" && q.Status != a.Status || !from.IsZero() && a.At.Before(from) || !until.IsZero() && !a.At.Before(until) {
			continue
		}
		if len(page.Entries) == q.Limit {
			c.Before = last
			page.NextCursor, e = g.encodeAuditCursor(p, q, c)
			if e != nil {
				return AuditPage{}, e
			}
			break
		}
		page.Entries = append(page.Entries, g.projectAudit(a, i, service))
		last = i
	}
	return page, nil
}
func (g *Gateway) ExportAudit(p Principal, q AuditQuery, locale string) (AuditExport, error) {
	return g.ExportAuditAs(p, q, locale, AuditExportMarkdown)
}
func (g *Gateway) ExportAuditAs(p Principal, q AuditQuery, locale string, format AuditExportFormat) (AuditExport, error) {
	if e := authorize(p, false); e != nil {
		return AuditExport{}, e
	}
	select {
	case g.exportBudget <- struct{}{}:
		defer func() { <-g.exportBudget }()
	default:
		return AuditExport{}, fail("audit_busy")
	}
	locale, format, e := normalizeAuditExport(locale, format)
	if e != nil {
		return AuditExport{}, e
	}
	page, e := g.QueryAudit(p, q)
	if e != nil {
		return AuditExport{}, e
	}
	return renderAuditExport(page, locale, format)
}

// ScopeState is applied before any public state/assistant read can bypass audit ACLs.
func (g *Gateway) scopeState(p Principal, s State) State {
	privateJobs := webdavPrivateAuditJobs(s.Jobs)
	g.addDevicePrivateRevocationsLocked(privateJobs)
	ftpJobs := ftpPrivateAuditJobs(s.Jobs)
	terminalJobs := terminalPrivateAuditJobs(s.Jobs)
	dockerJobs := dockerPrivateAuditJobs(s.Jobs)
	privateAudits := []Audit{}
	for _, a := range s.Audit {
		if (!mcpOperation(a.Action) || auditFullAccess(p)) && webdavPrivateAuditAllowed(p, a, privateJobs) && ftpPrivateAuditAllowed(p, a, ftpJobs) && terminalPrivateAuditAllowed(p, a, terminalJobs) && dockerPrivateAuditAllowed(p, a, dockerJobs) {
			privateAudits = append(privateAudits, a)
		}
	}
	s.Audit = privateAudits
	owned := make([]Job, 0, len(s.Jobs))
	for _, j := range s.Jobs {
		if mcpOperation(j.Operation) && !auditFullAccess(p) {
			continue
		}
		if owner, private := privateJobs[j.ID]; private && (!auditFullAccess(p) || j.Actor != p.Actor || owner != p.Actor) {
			continue
		}
		if (!dockerOperation(j.Operation) && !cloudflaredOperation(j.Operation) && !deviceOperation(j.Operation) && !terminalOperation(j.Operation) && !ftpOperation(j.Operation) && j.Operation != fileInitializeOperation && j.Operation != rcloneCopyOperation && !webdavOwnerReceiptOperation(j.Operation)) || auditFullAccess(p) && j.Actor == p.Actor {
			owned = append(owned, j)
		}
	}
	s.Jobs = owned
	if auditFullAccess(p) {
		return s
	}
	digests, jobs := g.auditIndexes()
	services := []Spec{}
	runtime := map[string]string{}
	diagnostics := map[string]HTTPDiagnostic{}
	forwardingDiagnostics := map[string]ForwardingDiagnostic{}
	for _, v := range s.Services {
		if auditAccess(p, v.Name) {
			services = append(services, v)
			runtime[v.Name] = s.Runtime[v.Name]
			if d, ok := s.ForwardingDiagnostics[v.Name]; ok {
				forwardingDiagnostics[v.Name] = d
			}
			if d, ok := s.HTTPDiagnostics[v.Name]; ok {
				diagnostics[v.Name] = d
			}
		}
	}
	s.Services = services
	s.Runtime = runtime
	s.HTTPDiagnostics = diagnostics
	s.ForwardingDiagnostics = forwardingDiagnostics
	ownJobs := ownAccountJobs(p, s.Jobs)
	scopedJobs := []Job{}
	for _, j := range s.Jobs {
		service := auditService(Audit{Service: j.Service, JobID: j.ID, Digest: j.Digest}, digests, jobs)
		if auditAccess(p, service) || (j.Actor == p.Actor && selfAccountOperation(j.Operation) && j.Service == "") {
			scopedJobs = append(scopedJobs, j)
		}
	}
	s.Jobs = scopedJobs
	audits := []Audit{}
	for _, a := range s.Audit {
		if auditAccess(p, auditService(a, digests, jobs)) || ownAccountAudit(p, a, ownJobs) {
			audits = append(audits, a)
		}
	}
	s.Audit = audits
	snaps := []ConfigSnapshot{}
	for _, snap := range s.Snapshots {
		filtered := []Spec{}
		for _, v := range snap.Services {
			if auditAccess(p, v.Name) {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) > 0 {
			snap.Services = filtered
			snaps = append(snaps, snap)
		}
	}
	s.Snapshots = snaps
	return s
}
func (g *Gateway) PublicState(p Principal) (State, error) {
	s, e := g.Snapshot(p)
	if e != nil {
		return s, e
	}
	s.Audit = []Audit{}
	for i := range s.Jobs {
		if s.Jobs[i].Operation == stunProbeOperation {
			s.Jobs[i] = sanitizeSTUNJob(s.Jobs[i])
		} else {
			s.Jobs[i].STUN = nil
		}
		if s.Jobs[i].Operation != cloudflareDNSUpdateOperation && !mcpOperation(s.Jobs[i].Operation) && !dockerOperation(s.Jobs[i].Operation) && !cloudflaredOperation(s.Jobs[i].Operation) && !deviceOperation(s.Jobs[i].Operation) && !terminalOperation(s.Jobs[i].Operation) && !ftpOperation(s.Jobs[i].Operation) && s.Jobs[i].Operation != wafOperation && !webdavOwnerReceiptOperation(s.Jobs[i].Operation) && s.Jobs[i].Operation != dlnaStartOperation && s.Jobs[i].Operation != dlnaStopOperation && s.Jobs[i].Operation != rcloneCopyOperation && s.Jobs[i].Operation != fileInitializeOperation && s.Jobs[i].Operation != "wol.configure" && s.Jobs[i].Operation != wolSendOperation && s.Jobs[i].Operation != frontendTLSOperation && s.Jobs[i].Operation != "ipdb.restore" && s.Jobs[i].Operation != "certificate.restore" && !observationOperation(s.Jobs[i].Operation) && !selfAccountOperation(s.Jobs[i].Operation) && !adminAccountOperation(s.Jobs[i].Operation) && !localIdentityOperation(s.Jobs[i].Operation) && !oidcOperation(s.Jobs[i].Operation) {
			s.Jobs[i].Operation = ""
			s.Jobs[i].RestoreVersion = 0
		}
		s.Jobs[i].Actor = g.pseudonym("actor", s.Jobs[i].Actor)
		if !auditStatuses[s.Jobs[i].Status] {
			s.Jobs[i].Status = "redacted"
		}
		switch s.Jobs[i].Code {
		case "docker_cancelled", "docker_preflight_denied", "docker_outcome_unknown", "terminal_process_unavailable", "ftp_listener_unavailable", "initialization_unconfirmed", "dlna_listener_unavailable", "dlna_folder_changed", "rclone_outcome_unknown", "ddns_receipt_unknown", "ddns_fixture_unavailable", "ddns_fixture_rejected", "ipdb_storage", "ipdb_unavailable", "ipdb_limit", "", "interrupted", "persistence_uncertain", "listen_failed", "site_unavailable", "site_changed", "site_limit", "unsafe_site_entry", "site_platform_unavailable":
		default:
			if !(s.Jobs[i].Operation == cloudflareDNSUpdateOperation && (s.Jobs[i].Code == "ddns_provider_response_verified" || s.Jobs[i].Code == "ddns_provider_unknown")) && !validWOLCode(s.Jobs[i].Code) && !validSTUNCode(s.Jobs[i].Code) && !validFrontendTLSCode(s.Jobs[i].Code) {
				s.Jobs[i].Code = "redacted"
			}
		}
	}
	return s, nil
}

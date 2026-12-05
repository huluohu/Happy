package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/waf"
	"time"
)

const wafFeatureSchema = 25
const wafOperation = "http.waf"
const wafHistoryLimit = 8

type wafVersion struct {
	RestartRestore   bool       `json:"restartRestore"`
	JobID            string     `json:"jobId"`
	Enabled          bool       `json:"enabled"`
	RollbackRevision uint64     `json:"rollbackRevision"`
	Revision         uint64     `json:"revision"`
	Digest           string     `json:"digest"`
	SpecDigest       string     `json:"specDigest"`
	Policy           waf.Policy `json:"policy"`
}
type wafBinding struct {
	Service    string       `json:"service"`
	SpecDigest string       `json:"specDigest"`
	Enabled    bool         `json:"enabled"`
	Pending    bool         `json:"pending"`
	Revision   uint64       `json:"revision"`
	JobID      string       `json:"jobId"`
	Versions   []wafVersion `json:"versions"`
}
type wafDisk struct {
	StoreID  string       `json:"storeId"`
	Format   int          `json:"format"`
	Engine   string       `json:"engine"`
	Bindings []wafBinding `json:"bindings"`
}

func wafObject(raw []byte, keys []string, out any) error {
	fields := map[string]bool{}
	for _, k := range keys {
		fields[k] = true
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) != len(keys) {
		return fail("waf_state_invalid")
	}
	for _, v := range values {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fail("waf_state_invalid")
		}
	}
	return strictObject(raw, fields, out)
}
func (v *wafVersion) UnmarshalJSON(b []byte) error {
	type plain wafVersion
	return wafObject(b, []string{"restartRestore", "jobId", "enabled", "rollbackRevision", "revision", "digest", "specDigest", "policy"}, (*plain)(v))
}
func (v *wafBinding) UnmarshalJSON(b []byte) error {
	type plain wafBinding
	return wafObject(b, []string{"service", "specDigest", "enabled", "pending", "revision", "jobId", "versions"}, (*plain)(v))
}
func (v *wafDisk) UnmarshalJSON(b []byte) error {
	type plain wafDisk
	return wafObject(b, []string{"storeId", "format", "engine", "bindings"}, (*plain)(v))
}
func wafSpecDigest(s Spec) string { s = copySpec(s); s.Enabled = false; return digest(s) }
func wafEligible(s Spec) bool {
	return s.Kind == "http" && s.HTTPTransfer == nil && !s.WebSocket && !isHTTPText(s) && s.HTTPRedirectURL == ""
}
func wafService(s diskState, name string) (Spec, bool) {
	for _, v := range s.Services {
		if v.Name == name {
			return copySpec(v), true
		}
	}
	return Spec{}, false
}
func wafStateBinding(s diskState, name string) (wafBinding, bool) {
	if s.WAF != nil {
		for _, v := range s.WAF.Bindings {
			if v.Service == name {
				return v, true
			}
		}
	}
	return wafBinding{}, false
}
func putWAFBinding(s *diskState, b wafBinding) {
	if s.WAF == nil {
		s.WAF = &wafDisk{Format: 1, Engine: waf.EngineVersion, Bindings: []wafBinding{}}
	}
	for i := range s.WAF.Bindings {
		if s.WAF.Bindings[i].Service == b.Service {
			s.WAF.Bindings[i] = b
			return
		}
	}
	s.WAF.Bindings = append(s.WAF.Bindings, b)
}
func validateWAFState(s diskState) error {
	if s.WAF == nil {
		if s.Schema == wafFeatureSchema {
			return fail("waf_state_invalid")
		}
		return nil
	}
	d := s.WAF
	if s.Schema < wafFeatureSchema || !frontendHex(d.StoreID, 24) || d.Format != 1 || d.Engine != waf.EngineVersion || len(d.Bindings) > 16 || s.Identity == nil {
		return fail("waf_state_invalid")
	}
	seen := map[string]bool{}
	for _, b := range d.Bindings {
		spec, ok := wafService(s, b.Service)
		if !ok || seen[b.Service] || !namePattern.MatchString(b.Service) || !frontendHex(b.SpecDigest, 32) || !frontendHex(b.JobID, 24) || b.Revision == 0 || b.Revision > s.Version+1 || len(b.Versions) < 1 || len(b.Versions) > wafHistoryLimit {
			return fail("waf_state_invalid")
		}
		seen[b.Service] = true
		var last uint64
		for _, v := range b.Versions {
			dg, e := waf.DigestPolicy(v.Policy)
			if e != nil || dg != v.Digest || !frontendHex(v.JobID, 24) || !frontendHex(v.SpecDigest, 32) || v.Revision <= last || v.Revision > b.Revision {
				return fail("waf_state_invalid")
			}
			jobs := 0
			for _, j := range s.Jobs {
				if j.ID == v.JobID {
					jobs++
					if j.Operation != wafOperation || j.Service != b.Service || j.Version != v.Revision || j.Digest != wafReviewDigest(wafVersionReview(b.Service, v)) {
						return fail("waf_state_invalid")
					}
					if v.Revision == b.Revision {
						if b.Pending && j.Status != "running" && j.Status != "unknown" || !b.Pending && j.Status != "succeeded" {
							return fail("waf_state_invalid")
						}
						if !b.Pending {
							audits := 0
							for _, a := range s.Audit {
								if a.JobID == j.ID {
									audits++
									if a.Action != wafOperation || a.Service != b.Service || a.Digest != j.Digest || a.Status != "succeeded" {
										return fail("waf_state_invalid")
									}
								}
							}
							if audits != 1 {
								return fail("waf_state_invalid")
							}
						}

					}
				}
			}
			if jobs != 1 {
				return fail("waf_state_invalid")
			}
			last = v.Revision
		}
		current := b.Versions[len(b.Versions)-1]
		if last != b.Revision || current.SpecDigest != b.SpecDigest || current.JobID != b.JobID || current.Enabled != b.Enabled {
			return fail("waf_state_invalid")
		}
		if b.Enabled && spec.Enabled && (!wafEligible(spec) || wafSpecDigest(spec) != b.SpecDigest) {
			return fail("waf_binding_requires_approval")
		}
	}
	return nil
}
func (g *Gateway) wafOwnerLocked(p Principal, service string, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	if p.Role != "owner" || !auditAccess(p, service) || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("forbidden")
	}
	return nil
}
func (g *Gateway) wafSpecLocked(s Spec) error {
	if g.wafRestartLocked[s.Name] && s.Enabled {
		return fail("waf_restart_locked")
	}
	b, ok := wafStateBinding(g.state, s.Name)
	if !ok || !b.Enabled {
		return nil
	}
	old, _ := wafService(g.state, s.Name)
	if wafSpecDigest(s) != b.SpecDigest && (old.Enabled || s.Enabled) {
		return fail("waf_binding_requires_approval")
	}
	return nil
}

type WAFStageDraft struct {
	Service string     `json:"service"`
	Version uint64     `json:"version"`
	Policy  waf.Policy `json:"policy"`
}
type WAFStagePublic struct {
	ID      string    `json:"id"`
	Service string    `json:"service"`
	Digest  string    `json:"digest"`
	Version uint64    `json:"version"`
	Expires time.Time `json:"expires"`
}
type WAFDraft struct {
	Service          string `json:"service"`
	Version          uint64 `json:"version"`
	StageID          string `json:"stageId,omitempty"`
	Enabled          bool   `json:"enabled"`
	RollbackRevision uint64 `json:"rollbackRevision,omitempty"`
}
type WAFReview struct {
	RestartRestore   bool       `json:"restartRestore"`
	Service          string     `json:"service"`
	Enabled          bool       `json:"enabled"`
	Digest           string     `json:"digest"`
	Engine           string     `json:"engine"`
	Mode             string     `json:"mode"`
	Rules            int        `json:"rules"`
	Exceptions       int        `json:"exceptions"`
	SpecDigest       string     `json:"specDigest"`
	RollbackRevision uint64     `json:"rollbackRevision,omitempty"`
	Policy           waf.Policy `json:"policy"`
}
type WAFPlan struct {
	Plan
	WAF WAFReview `json:"waf"`
}
type wafStage struct {
	public     WAFStagePublic
	principal  Principal
	specDigest string
	engine     *waf.Engine
}
type wafApproval struct {
	stageID string
	review  WAFReview
}

type WAFVersionView struct {
	Revision   uint64     `json:"revision"`
	Digest     string     `json:"digest"`
	SpecDigest string     `json:"specDigest"`
	Policy     waf.Policy `json:"policy"`
}
type WAFView struct {
	Service         string           `json:"service"`
	Version         uint64           `json:"version"`
	Enabled         bool             `json:"enabled"`
	Status          string           `json:"status"`
	Digest          string           `json:"digest"`
	Engine          string           `json:"engine"`
	Revision        uint64           `json:"revision"`
	RestartLocked   bool             `json:"restartLocked"`
	LedgerRemaining int              `json:"ledgerRemaining"`
	HistoryLimit    int              `json:"historyLimit"`
	Versions        []WAFVersionView `json:"versions"`
	Requests        uint64           `json:"requests"`
	Blocked         uint64           `json:"blocked"`
	Last            waf.Result       `json:"last"`
}

func (g *Gateway) ReadWAF(p Principal, service string) (WAFView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.wafOwnerLocked(p, service, false); e != nil {
		return WAFView{}, e
	}
	s, ok := wafService(g.state, service)
	if !ok {
		if g.wafRestartLocked[service] {
			return WAFView{Service: service, Version: g.state.Version, Engine: waf.EngineVersion, Status: "orphan_locked", RestartLocked: true, HistoryLimit: wafHistoryLimit, Versions: []WAFVersionView{}, LedgerRemaining: 0}, nil
		}
		return WAFView{}, fail("waf_protocol_unsupported")
	}
	if !wafEligible(s) {
		return WAFView{}, fail("waf_protocol_unsupported")
	}
	v := WAFView{Service: service, Version: g.state.Version, Engine: waf.EngineVersion, HistoryLimit: wafHistoryLimit, Status: "unconfigured", Versions: []WAFVersionView{}}
	// Clone the private policy graph so callers cannot mutate persisted history.
	state := clone(g.state)
	if b, ok := wafStateBinding(state, service); ok {
		v.Enabled = b.Enabled
		v.Revision = b.Revision
		v.Digest = b.Versions[len(b.Versions)-1].Digest
		v.Status = "disabled"
		if b.Enabled {
			v.Status = "stopped"
			if b.SpecDigest != wafSpecDigest(s) {
				v.Status = "approval_required"
			}
			if f := g.forwards[service]; f != nil {
				if rt := f.waf.Load(); rt != nil && rt.engine != nil {
					v.Status = "active"
					rt.mu.Lock()
					v.Requests = rt.requests
					v.Blocked = rt.blocked
					v.Last = rt.last
					v.Last.Matches = append([]waf.Match{}, rt.last.Matches...)
					v.Last.Excepted = append([]int{}, rt.last.Excepted...)
					rt.mu.Unlock()
				}
			}
		}
		if b.Pending {
			v.Status = "recovery_required"
		}
		for _, h := range b.Versions {
			v.Versions = append(v.Versions, WAFVersionView{Revision: h.Revision, Digest: h.Digest, SpecDigest: h.SpecDigest, Policy: h.Policy})
		}
	}
	v.RestartLocked = g.wafRestartLocked[service]
	v.LedgerRemaining = wafLedgerServiceLimit
	if g.wafLedger != nil {
		for _, r := range g.wafLedger.Entries {
			if r.Service == service {
				v.LedgerRemaining--
			}
		}
	}
	if g.wafLedger != nil && wafLedgerLimit-len(g.wafLedger.Entries) < v.LedgerRemaining {
		v.LedgerRemaining = wafLedgerLimit - len(g.wafLedger.Entries)
	}
	if v.RestartLocked {
		v.Status = "restart_locked"
		if b, ok := wafStateBinding(g.state, service); !ok || b.Pending {
			v.Status = "unknown"
		}
	}
	return v, nil
}

func wafVersionReview(service string, v wafVersion) WAFReview {
	return WAFReview{RestartRestore: v.RestartRestore, Service: service, Enabled: v.Enabled, Digest: v.Digest, Engine: waf.EngineVersion, Mode: v.Policy.Mode, Rules: len(v.Policy.Rules), Exceptions: len(v.Policy.Exceptions), SpecDigest: v.SpecDigest, RollbackRevision: v.RollbackRevision, Policy: v.Policy}
}

// A durable pending job already reserved this configuration generation. Never
// reuse its revision for a fresh recovery approval after restart. No policy or
// listener is activated; the permanent ledger keeps every service locked.
func reserveWAFIntentVersion(s *diskState) {
	if s.WAF == nil {
		return
	}
	for _, b := range s.WAF.Bindings {
		if b.Pending && b.Revision > s.Version {
			s.Version = b.Revision
			s.AppliedVersion = 0
		}
	}
}

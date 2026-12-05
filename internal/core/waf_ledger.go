package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/waf"
	"io"
	"os"
	"path/filepath"
	"reflect"
)

const wafLedgerLimit = 128
const wafLedgerServiceLimit = 16
const wafLedgerBytes = 96 << 10

// Permanent deny-only intent evidence. Never cleared, compacted or used to grant
// runtime authority. Every process restart needs a new current owner approval.
type wafIntent struct {
	Service        string `json:"service"`
	JobID          string `json:"jobId"`
	Revision       uint64 `json:"revision"`
	SpecDigest     string `json:"specDigest"`
	PolicyDigest   string `json:"policyDigest"`
	ApprovalDigest string `json:"approvalDigest"`
	Mode           string `json:"mode"`
	Action         string `json:"action"`
}
type wafLedger struct {
	file          *os.File
	bytes         int64
	Format        int         `json:"format"`
	Engine        string      `json:"engine"`
	StoreID       string      `json:"storeId"`
	PathDigest    string      `json:"pathDigest"`
	IdentityEpoch string      `json:"identityEpoch"`
	Entries       []wafIntent `json:"entries"`
}

func (v *wafIntent) UnmarshalJSON(b []byte) error {
	type plain wafIntent
	return wafObject(b, []string{"service", "jobId", "revision", "specDigest", "policyDigest", "approvalDigest", "mode", "action"}, (*plain)(v))
}
func (v *wafLedger) UnmarshalJSON(b []byte) error {
	type plain wafLedger
	return wafObject(b, []string{"format", "engine", "storeId", "pathDigest", "identityEpoch", "entries"}, (*plain)(v))
}
func wafPathDigest(path string) string {
	p, e := filepath.Abs(path)
	if e != nil {
		return ""
	}
	s := sha256.Sum256([]byte(filepath.Clean(p)))
	return hex.EncodeToString(s[:])
}
func loadWAFLedger(path string, s diskState) (*wafLedger, error) {
	name := path + ".waf-intents"
	before, e := os.Lstat(name)
	if os.IsNotExist(e) {
		if s.WAF != nil {
			return nil, fail("waf_recovery_required")
		}
		return nil, nil
	}
	if e != nil || !before.Mode().IsRegular() || !wafPrivateOwner(before) || before.Size() < 1 || before.Size() > wafLedgerBytes {
		return nil, fail("waf_recovery_required")
	}
	f, e := os.OpenFile(name, os.O_RDWR|os.O_APPEND, 0)
	if e != nil {
		return nil, fail("waf_recovery_required")
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	info, e := f.Stat()
	if e != nil || !os.SameFile(before, info) {
		return nil, fail("waf_recovery_required")
	}
	raw, e := io.ReadAll(io.LimitReader(f, wafLedgerBytes+1))
	after, ae := os.Lstat(name)
	if e != nil || ae != nil || !os.SameFile(info, after) || len(raw) > wafLedgerBytes {
		return nil, fail("waf_recovery_required")
	}
	var v wafLedger
	lines := bytes.Split(raw, []byte("\n"))
	if len(lines) < 3 || len(lines) > wafLedgerLimit+2 || len(lines[len(lines)-1]) != 0 || json.Unmarshal(lines[0], &v) != nil || len(v.Entries) != 0 {
		return nil, fail("waf_recovery_required")
	}
	for _, line := range lines[1 : len(lines)-1] {
		var r wafIntent
		if json.Unmarshal(line, &r) != nil {
			return nil, fail("waf_recovery_required")
		}
		v.Entries = append(v.Entries, r)
	}
	if s.Identity == nil || v.Format != 1 || v.Engine != waf.EngineVersion || !frontendHex(v.StoreID, 24) || v.PathDigest != wafPathDigest(path) || v.IdentityEpoch != s.Identity.Epoch() || len(v.Entries) < 1 || len(v.Entries) > wafLedgerLimit {
		return nil, fail("waf_recovery_required")
	}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, r := range v.Entries {
		counts[r.Service]++
		if !namePattern.MatchString(r.Service) || !frontendHex(r.JobID, 24) || r.Revision == 0 || r.Revision > 9007199254740991 || !frontendHex(r.SpecDigest, 32) || !frontendHex(r.PolicyDigest, 32) || !frontendHex(r.ApprovalDigest, 32) || r.Mode != "detect" && r.Mode != "enforce" || r.Action != "enable" && r.Action != "disable" && r.Action != "restore-enable" && r.Action != "restore-disable" || seen[r.JobID] || counts[r.Service] > wafLedgerServiceLimit {
			return nil, fail("waf_recovery_required")
		}
		seen[r.JobID] = true
	}
	if s.WAF != nil {
		if s.WAF.StoreID != v.StoreID {
			return nil, fail("waf_recovery_required")
		}
		for _, b := range s.WAF.Bindings {
			for _, h := range b.Versions {
				found := false
				for _, r := range v.Entries {
					if r.JobID == h.JobID && r.Service == b.Service && r.Revision == h.Revision && r.SpecDigest == h.SpecDigest && r.PolicyDigest == h.Digest && r.ApprovalDigest == wafReviewDigest(wafVersionReview(b.Service, h)) && r.Mode == h.Policy.Mode && r.Action == wafIntentAction(wafVersionReview(b.Service, h)) {
						found = true
						break
					}
				}
				if !found {
					return nil, fail("waf_recovery_required")
				}
			}
		}
	}
	v.file = f
	v.bytes = int64(len(raw))
	keep = true
	return &v, nil
}
func (g *Gateway) ensureWAFLedgerLocked() {
	if g.wafLedger == nil {
		g.wafLedger = &wafLedger{Format: 1, Engine: waf.EngineVersion, StoreID: NewID(), PathDigest: wafPathDigest(g.path), IdentityEpoch: g.state.Identity.Epoch(), Entries: []wafIntent{}}
	}
}
func (g *Gateway) recordWAFIntentLocked(j Job, r WAFReview) error {
	g.ensureWAFLedgerLocked()
	v := *g.wafLedger
	v.Entries = append([]wafIntent{}, v.Entries...)
	n := 0
	for _, old := range v.Entries {
		if old.Service == j.Service {
			n++
		}
	}
	if len(v.Entries) >= wafLedgerLimit || n >= wafLedgerServiceLimit {
		return fail("capacity")
	}
	action := wafIntentAction(r)
	v.Entries = append(v.Entries, wafIntent{Service: j.Service, JobID: j.ID, Revision: j.Version, SpecDigest: r.SpecDigest, PolicyDigest: r.Digest, ApprovalDigest: j.Digest, Mode: r.Mode, Action: action})
	raw, e := json.Marshal(v.Entries[len(v.Entries)-1])
	if e != nil {
		return fail("capacity")
	}
	raw = append(raw, '\n')
	created := false
	if v.file == nil {
		header := v
		header.Entries = []wafIntent{}
		h, e := json.Marshal(header)
		if e != nil {
			return fail("outcome_unknown")
		}
		raw = append(append(h, '\n'), raw...)
		if len(raw) > wafLedgerBytes {
			return fail("capacity")
		}
		f, e := os.OpenFile(g.path+".waf-intents", os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
		if e != nil {
			return fail("outcome_unknown")
		}
		v.file = f
		created = true
		// Retain custody even on an uncertain first append; never reopen/adopt it.
		g.wafLedger.file = f
	} else {
		before, e := os.Lstat(g.path + ".waf-intents")
		info, se := v.file.Stat()
		if e != nil || se != nil || !before.Mode().IsRegular() || !wafPrivateOwner(before) || !os.SameFile(before, info) || info.Size() != v.bytes {
			return fail("outcome_unknown")
		}
	}
	if v.bytes+int64(len(raw)) > wafLedgerBytes {
		return fail("capacity")
	}
	written, e := v.file.Write(raw)
	if e == nil && written != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		if g.wafLedgerSync != nil {
			e = g.wafLedgerSync(v.file)
		} else {
			e = v.file.Sync()
		}
	}
	if e == nil && created {
		var d *os.File
		d, e = os.Open(filepath.Dir(g.path))
		if e == nil {
			e = d.Sync()
			d.Close()
		}
	}
	if e != nil {
		return fail("outcome_unknown")
	}
	info, se := v.file.Stat()
	current, ce := os.Lstat(g.path + ".waf-intents")
	if se != nil || ce != nil || !wafPrivateOwner(current) || !os.SameFile(info, current) || info.Size() != v.bytes+int64(len(raw)) {
		return fail("outcome_unknown")
	}
	v.bytes += int64(len(raw))
	g.wafLedger = &v
	return nil
}
func (g *Gateway) wafLedgerCapacityLocked(service string) bool {
	if g.wafLedger == nil {
		return true
	}
	if len(g.wafLedger.Entries) >= wafLedgerLimit {
		return false
	}
	n := 0
	for _, r := range g.wafLedger.Entries {
		if r.Service == service {
			n++
		}
	}
	return n < wafLedgerServiceLimit
}

func wafIntentAction(r WAFReview) string {
	a := "disable"
	if r.Enabled {
		a = "enable"
	}
	if r.RestartRestore {
		a = "restore-" + a
	}
	return a
}

// UID-based owner custody is required where the OS exposes it. Platforms without
// that primitive fail closed rather than treating permissive mode bits as ACLs.
func wafPrivateOwner(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	v := reflect.ValueOf(info.Sys())
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	v = v.Elem()
	if v.Kind() != reflect.Struct {
		return false
	}
	uid := v.FieldByName("Uid")
	return uid.IsValid() && uid.CanUint() && uid.Uint() == uint64(os.Geteuid())
}

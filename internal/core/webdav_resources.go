package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/webdavservice"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const webdavFeatureSchema = 22
const webdavInitializeOperation = "webdav.initialize"

type WebDAVSubjectBinding struct {
	Username    string `json:"username"`
	SubjectID   string `json:"subjectID"`
	Retired     bool   `json:"retired"`
	ReadOnlyFor string `json:"readOnlyFor,omitempty"`
}

func (b *WebDAVSubjectBinding) UnmarshalJSON(raw []byte) error {
	keys := []string{"username", "subjectID", "retired"}
	fields, e := wolExactObject(raw, append(keys, "readOnlyFor"), keys)
	if e != nil {
		return fail("webdav_state_invalid")
	}
	type plain WebDAVSubjectBinding
	if json.Unmarshal(raw, (*plain)(b)) != nil || fields["readOnlyFor"] != nil && b.ReadOnlyFor == "" {
		return fail("webdav_state_invalid")
	}
	return nil
}

// The account binding and actual storage subject are different for a reader.
func webdavSubject(subjects []WebDAVSubjectBinding, user string) (WebDAVSubjectBinding, string, bool) {
	for _, account := range subjects {
		if account.Username != user || account.Retired {
			continue
		}
		if account.ReadOnlyFor == "" {
			return account, account.SubjectID, true
		}
		for _, owner := range subjects {
			if owner.Username == account.ReadOnlyFor && owner.ReadOnlyFor == "" && !owner.Retired {
				return account, owner.SubjectID, true
			}
		}
		return WebDAVSubjectBinding{}, "", false
	}
	return WebDAVSubjectBinding{}, "", false
}

type webdavResourceGuard struct {
	Schema        int                    `json:"schema"`
	ResourceID    string                 `json:"resourceID"`
	Service       string                 `json:"service"`
	OwnerID       string                 `json:"ownerID"`
	IdentityEpoch string                 `json:"identityEpoch"`
	Phase         string                 `json:"phase"`
	PlanID        string                 `json:"planID"`
	JobID         string                 `json:"jobID"`
	Subjects      []WebDAVSubjectBinding `json:"subjects"`
	Limits        webdavservice.Limits   `json:"limits"`
}

func (g *webdavResourceGuard) UnmarshalJSON(raw []byte) error {
	keys := []string{"schema", "resourceID", "service", "ownerID", "identityEpoch", "phase", "planID", "jobID", "subjects", "limits"}
	values, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return fail("webdav_state_invalid")
	}
	limits := []string{"MaxFileBytes", "MaxTotalBytes", "MaxEntries"}
	if _, e = wolExactObject(values["limits"], limits, limits); e != nil {
		return fail("webdav_state_invalid")
	}
	type plain webdavResourceGuard
	return json.Unmarshal(raw, (*plain)(g))
}

type webdavResourceRegistry map[string]webdavResourceGuard

func (r *webdavResourceRegistry) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fail("webdav_state_invalid")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("webdav_state_invalid")
	}
	allowed := map[string]bool{}
	for k := range fields {
		allowed[k] = true
	}
	type plain webdavResourceRegistry
	var result plain
	if strictObject(raw, allowed, &result) != nil {
		return fail("webdav_state_invalid")
	}
	*r = webdavResourceRegistry(result)
	return nil
}
func webdavResourceID(id string) bool {
	return len(id) == 36 && strings.HasPrefix(id, "dav-") && validWOLHex(id[4:], 32)
}

// Public receipt projection uses the established actor pseudonym. Persistent
// state additionally binds job.Actor to the raw64hex registry OwnerID.
func validWebDAVReceiptActor(actor string) bool {
	return validWOLHex(actor, 64) || len(actor) == 30 && strings.HasPrefix(actor, "actor-") && validWOLHex(actor[6:], 24)
}
func validWebDAVInitializer(j Job) bool {
	if !webdavOwnerReceiptOperation(j.Operation) {
		return true
	}
	if j.Operation == webdavReaderGrantOperation && j.Status != "succeeded" &&
		!(j.Status == "unknown" && j.Code == "persistence_uncertain") {
		return false
	}
	return validWOLHex(j.ID, 48) && validWOLHex(j.PlanID, 48) && validWOLHex(j.Digest, 64) && namePattern.MatchString(j.Service) && validWebDAVReceiptActor(j.Actor) && j.Version <= wolMaxSafeInteger && !j.At.IsZero() && j.At.Location() == time.UTC && j.WOL == nil && j.STUN == nil && j.SessionSelection == nil && j.RestoreVersion == 0 && ((j.Status == "running" || j.Status == "succeeded") && j.Code == "" || j.Status == "unknown" && (j.Code == "interrupted" || j.Code == "persistence_uncertain" || j.Code == "initialization_unconfirmed"))
}
func taggedWebDAVInitializationJob(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var operation string
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &operation) == nil && webdavOwnerReceiptOperation(operation) {
			return true
		}
	}
	return false
}
func validateWebDAVInitializerJSON(raw []byte, j Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at"}
	allowed := append(append([]string{}, keys...), "code")
	values, e := wolExactObject(raw, allowed, keys)
	if e != nil || !webdavOwnerReceiptOperation(j.Operation) || !validWebDAVInitializer(j) {
		return fail("webdav_receipt_invalid")
	}
	_, code := values["code"]
	if code != (j.Status == "unknown") {
		return fail("webdav_receipt_invalid")
	}
	return nil
}
func validateWebDAVState(s diskState) error {
	if s.Schema < webdavFeatureSchema {
		if len(s.WebDAVResources) > 0 {
			return fail("feature_schema_invalid")
		}
		for _, services := range stateFeatureServices(s) {
			for _, v := range services {
				if v.Kind == "webdav" || v.WebDAV != nil {
					return fail("feature_schema_invalid")
				}
			}
		}
		return nil
	}
	if len(s.WebDAVResources) > 16 {
		return fail("webdav_capacity")
	}
	seenSubjects := map[string]bool{}
	seenJobs := map[string]bool{}
	for id, g := range s.WebDAVResources {
		if id != g.ResourceID || !webdavResourceID(id) || g.Schema != 1 && g.Schema != 2 || !namePattern.MatchString(g.Service) || !validWOLHex(g.OwnerID, 64) || !validWOLHex(g.IdentityEpoch, 64) || !validWOLHex(g.PlanID, 48) || !validWOLHex(g.JobID, 48) || (g.Phase != "initializing" && g.Phase != "ready") || len(g.Subjects) < 1 || len(g.Subjects) > 8 || g.Limits != (webdavservice.Limits{MaxFileBytes: 64 << 20, MaxTotalBytes: 256 << 20, MaxEntries: 1024}) {
			return fail("webdav_state_invalid")
		}
		users := map[string]bool{}
		owners := map[string]WebDAVSubjectBinding{}
		for _, b := range g.Subjects {
			if !validBusinessAuthUsername(b.Username) || users[b.Username] || len(b.SubjectID) != 39 || !strings.HasPrefix(b.SubjectID, "davsub-") || !validWOLHex(b.SubjectID[7:], 32) || seenSubjects[b.SubjectID] {
				return fail("webdav_state_invalid")
			}
			users[b.Username] = true
			seenSubjects[b.SubjectID] = true
			if b.ReadOnlyFor == "" {
				owners[b.Username] = b
			}
		}
		if (g.Schema == 2) != (len(owners) != len(g.Subjects)) {
			return fail("webdav_state_invalid")
		}
		for _, b := range g.Subjects {
			if b.ReadOnlyFor != "" {
				owner, ok := owners[b.ReadOnlyFor]
				if !ok || owner.Retired && !b.Retired {
					return fail("webdav_state_invalid")
				}
			}
		}
		matched := false
		for _, j := range s.Jobs {
			if j.ID != g.JobID && j.PlanID != g.PlanID {
				continue
			}
			if matched || j.ID != g.JobID || j.PlanID != g.PlanID || j.Operation != webdavInitializeOperation || j.Service != g.Service || j.Actor != g.OwnerID || j.Version > s.Version || !validWebDAVInitializer(j) || g.Phase == "ready" && j.Status == "running" || g.Phase == "initializing" && j.Status == "succeeded" {
				return fail("webdav_receipt_invalid")
			}
			matched = true
			seenJobs[j.ID] = true
			keys := 0
			for key, jid := range s.Keys {
				if jid == j.ID {
					if !strings.HasPrefix(key, j.Actor+":k-") || !validWOLHex(strings.TrimPrefix(key, j.Actor+":k-"), 32) {
						return fail("webdav_receipt_invalid")
					}
					keys++
				}
			}
			if keys != 1 {
				return fail("webdav_receipt_invalid")
			}
		}
		if !matched {
			return fail("webdav_receipt_invalid")
		}
	}
	for _, j := range s.Jobs {
		if j.Operation == webdavInitializeOperation && !seenJobs[j.ID] {
			return fail("webdav_receipt_invalid")
		}
	}
	for _, services := range stateFeatureServices(s) {
		for _, v := range services {
			if v.Kind == "webdav" || v.WebDAV != nil {
				if e := validateWebDAVSpec(v); e != nil {
					return e
				}
				guard, ok := s.WebDAVResources[v.WebDAV.ResourceID]
				if !ok || guard.Service != v.Name || guard.Phase != "ready" {
					return fail("webdav_resource_unavailable")
				}
			}
		}
	}
	return nil
}
func webdavNativeCustody(f *os.File, dir bool) bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return false
	}
	info, e := f.Stat()
	if e != nil {
		return false
	}
	if dir {
		return privateFileDirectory(info) && localDescriptorACL(f)
	}
	return info.Mode() == 0600 && localPrivateFile(f, info)
}
func (g *Gateway) webdavParent() (*os.Root, error) {
	p := filepath.Dir(g.path)
	if e := localCheckAncestry(p, true); e != nil {
		return nil, e
	}
	before, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	root, e := siteRoot(p)
	if e != nil {
		return nil, e
	}
	f, e := root.Open(".")
	if e != nil {
		root.Close()
		return nil, e
	}
	actual, e := f.Stat()
	safe := e == nil && os.SameFile(before, actual) && webdavNativeCustody(f, true)
	f.Close()
	if !safe {
		root.Close()
		return nil, fail("webdav_resource_unavailable")
	}
	return root, nil
}
func (g *Gateway) openWebDAVResources() error {
	g.webdavResources = map[string]*webdavservice.PrivateResources{}
	for id, guard := range g.state.WebDAVResources {
		if guard.Phase != "ready" {
			continue
		}
		parent, e := g.webdavParent()
		if e != nil {
			return e
		}
		r, e := webdavservice.OpenPrivateWithCustody(parent, id, webdavNativeCustody)
		parent.Close()
		if e != nil {
			return fail("webdav_resource_unavailable")
		}
		if r.Limits() != guard.Limits {
			r.Close()
			return fail("webdav_resource_unavailable")
		}
		g.webdavResources[id] = r
	}
	return nil
}
func (g *Gateway) closeWebDAVResources() {
	g.webdavWorkers.Wait()
	for _, r := range g.webdavResources {
		r.Close()
	}
}
func (g *Gateway) webdavGuardLocked(id, service string) (webdavResourceGuard, bool) {
	guard, ok := g.state.WebDAVResources[id]
	if !ok || g.closed || g.state.WriteBlocked || g.state.Identity == nil || guard.Phase != "ready" || guard.Service != service || guard.IdentityEpoch != g.state.Identity.Epoch() || g.webdavResources[id] == nil {
		return webdavResourceGuard{}, false
	}
	blocked, closed := g.webdavResources[id].AuthorityState()
	if blocked || closed {
		return webdavResourceGuard{}, false
	}
	j := g.fileInitializationJobLocked(guard.JobID)
	if j.Operation != webdavInitializeOperation || j.PlanID != guard.PlanID || j.Status != "succeeded" || j.Code != "" || !validWebDAVInitializer(j) {
		return webdavResourceGuard{}, false
	}
	return guard, true
}
func (g *Gateway) webdavConfigurationLocked(p Principal, s Spec) error {
	if s.Kind != "webdav" && s.WebDAV == nil {
		return nil
	}
	if s.WebDAV == nil {
		return fail("webdav_policy_invalid")
	}
	if e := g.businessAuthOwnerLocked(p); e != nil {
		return e
	}
	guard, ok := g.webdavGuardLocked(s.WebDAV.ResourceID, s.Name)
	if !ok || guard.OwnerID != p.Actor {
		return fail("webdav_resource_unavailable")
	}
	return nil
}

// A reader must not know the password of a different staged account,
// even if it is not the writer to which this resource points.
func (g *Gateway) webdavReaderSecretsLocked(s Spec, stage *businessAuthStage) error {
	if s.Kind != "webdav" || s.WebDAV == nil || stage == nil || len(stage.reusedSecretUsers) == 0 {
		return nil
	}
	guard, ok := g.webdavGuardLocked(s.WebDAV.ResourceID, s.Name)
	if !ok {
		return fail("webdav_resource_unavailable")
	}
	for _, account := range guard.Subjects {
		if account.ReadOnlyFor != "" && stage.reusedSecretUsers[account.Username] {
			return fail("business_auth_invalid")
		}
	}
	return nil
}

// A missing approved business user is retired across every resource associated
// with this service, including retained resources no longer selected by a Spec.
// Disabling/restarting a WebDAV service does not by itself delete its subjects.
func webdavRetireMissingSubjects(next *diskState, s Spec, stage *businessAuthStage) {
	present := map[string]bool{}
	if stage != nil {
		for _, u := range stage.users {
			present[u.username] = true
		}
	}
	for id, guard := range next.WebDAVResources {
		if guard.Service != s.Name {
			continue
		}
		if stage == nil && s.Kind == "webdav" {
			continue
		}
		retired := map[string]bool{}
		for i := range guard.Subjects {
			if s.Kind != "webdav" || !present[guard.Subjects[i].Username] {
				guard.Subjects[i].Retired = true
			}
			if guard.Subjects[i].Retired {
				retired[guard.Subjects[i].Username] = true
			}
		}
		for i := range guard.Subjects {
			if retired[guard.Subjects[i].ReadOnlyFor] {
				guard.Subjects[i].Retired = true
			}
		}
		next.WebDAVResources[id] = guard
	}
}

// WebDAVResourceSummary is the owner-only, path-free inventory for management UI.
// It is a read model, never authority to create/adopt/rebind a private root.
type WebDAVResourceSummary struct {
	Status     string                 `json:"status"`
	Code       string                 `json:"code"`
	ResourceID string                 `json:"resourceID"`
	Service    string                 `json:"service"`
	Phase      string                 `json:"phase"`
	PlanID     string                 `json:"planID"`
	Subjects   []WebDAVSubjectBinding `json:"subjects"`
	Limits     webdavservice.Limits   `json:"limits"`
	Blocked    bool                   `json:"blocked"`
}

func (g *Gateway) ListWebDAVResources(p Principal) ([]WebDAVResourceSummary, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return nil, e
	}
	if g.state.Identity == nil || p.Role != "owner" || p.Scoped {
		return nil, fail("webdav_forbidden")
	}
	out := []WebDAVResourceSummary{}
	for id, guard := range g.state.WebDAVResources {
		if guard.OwnerID != p.Actor {
			continue
		}
		_, ready := g.webdavGuardLocked(id, guard.Service)
		out = append(out, WebDAVResourceSummary{Status: g.fileInitializationJobLocked(guard.JobID).Status, Code: g.fileInitializationJobLocked(guard.JobID).Code, ResourceID: id, Service: guard.Service, Phase: guard.Phase, PlanID: guard.PlanID, Subjects: append([]WebDAVSubjectBinding(nil), guard.Subjects...), Limits: guard.Limits, Blocked: !ready})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ResourceID < out[j].ResourceID })
	return out, nil
}

// Initializer jobs include private management subject-binding provenance. They
// are not service-readable events, even for another unrestricted owner.
func webdavPrivateAuditJobs(jobs []Job) map[string]string {
	out := map[string]string{}
	for _, j := range jobs {
		if webdavOwnerReceiptOperation(j.Operation) || cloudflaredOperation(j.Operation) || deviceOperation(j.Operation) {
			out[j.ID] = j.Actor
		}
	}
	return out
}
func webdavPrivateAuditAllowed(p Principal, a Audit, jobs map[string]string) bool {
	owner, private := jobs[a.JobID]
	if !webdavOwnerReceiptOperation(a.Action) && !cloudflaredOperation(a.Action) && !deviceOperation(a.Action) && !private {
		return true
	}
	return private && auditFullAccess(p) && p.Actor == owner && a.Actor == owner
}

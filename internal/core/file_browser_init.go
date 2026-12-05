package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/filebrowser"
)

const privateFilesSchema = 19
const fileInitializeOperation = "files.initialize"

type privateFilesGuard struct {
	Schema  int    `json:"schema"`
	StoreID string `json:"storeId"`
	Phase   string `json:"phase"`
	PlanID  string `json:"planId"`
	JobID   string `json:"jobId"`
}

func (v *privateFilesGuard) UnmarshalJSON(raw []byte) error {
	keys := []string{"schema", "storeId", "phase", "planId", "jobId"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("files_storage_unavailable")
	}
	type plain privateFilesGuard
	var p plain
	if e := json.Unmarshal(raw, &p); e != nil {
		return e
	}
	*v = privateFilesGuard(p)
	return nil
}
func validFileInitializationJob(j Job) bool {
	if j.Operation != fileInitializeOperation {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || j.Actor == "" || !utf8.ValidString(j.Actor) || len(j.Actor) > 256 || j.Version > filebrowser.MaxSafeInteger || j.At.IsZero() || j.At.Year() < 1 || j.At.Year() > 9999 || j.At.Location() != time.UTC || j.Service != "" || j.RestoreVersion != 0 || j.WOL != nil || j.STUN != nil || j.SessionSelection != nil || j.Rclone != nil {
		return false
	}
	return (j.Status == "running" || j.Status == "succeeded") && j.Code == "" || j.Status == "unknown" && (j.Code == "interrupted" || j.Code == "persistence_uncertain")
}

// Feature-scoped encoding preserves every legacy Job's existing shape/semantics.
func (j Job) MarshalJSON() ([]byte, error) {
	if !validDockerJob(j) {
		return nil, fail("docker_receipt_invalid")
	}
	if !validTerminalJob(j) {
		return nil, fail("terminal_receipt_invalid")
	}
	if !validWebDAVInitializer(j) {
		return nil, fail("webdav_receipt_invalid")
	}
	if !validCloudflaredJob(j) || !validDeviceJob(j) || !validFileInitializationJob(j) || !validDLNAJob(j) || !validRcloneJob(j) {
		return nil, fail("files_receipt_invalid")
	}
	type plain Job
	return json.Marshal(plain(j))
}

// Look at every operation occurrence before the legacy map decoder can discard
// duplicates or aliases. A hidden initializer must still enter the strict codec.
func taggedFileInitializationJob(raw []byte) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return false
		}
		k, ok := tok.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var op string
		if strings.EqualFold(k, "operation") && json.Unmarshal(value, &op) == nil && op == fileInitializeOperation {
			return true
		}
	}
	return false
}
func validateFileInitializationJobJSON(raw []byte, j Job) error {
	keys := []string{"operation", "planId", "id", "actor", "digest", "status", "version", "at"}
	allowed := append(append([]string{}, keys...), "code")
	values, e := wolExactObject(raw, allowed, keys)
	if e != nil || j.Operation != fileInitializeOperation || !validFileInitializationJob(j) {
		return fail("files_receipt_invalid")
	}
	_, code := values["code"]
	if code != (j.Status == "unknown") {
		return fail("files_receipt_invalid")
	}
	return nil
}
func validatePrivateFilesState(s diskState) error {
	v := s.PrivateFiles
	if v == nil {
		if s.Schema == privateFilesSchema {
			return fail("feature_schema_invalid")
		}
		for _, j := range s.Jobs {
			if j.Operation == fileInitializeOperation {
				return fail("feature_schema_invalid")
			}
		}
		return nil
	}
	if (s.Schema < privateFilesSchema || !supportedStateSchema(s.Schema) || (s.Schema == oidcFeatureSchema && s.OIDC == nil)) || v.Schema != 1 || !strings.HasPrefix(v.StoreID, "fs-") || !validWOLHex(strings.TrimPrefix(v.StoreID, "fs-"), 32) || !validWOLHex(v.PlanID, 48) || !validWOLHex(v.JobID, 48) || (v.Phase != "initializing" && v.Phase != "ready") {
		return fail("feature_schema_invalid")
	}
	count := 0
	for _, j := range s.Jobs {
		if j.Operation != fileInitializeOperation {
			// Guard identifiers must resolve only to the original initializer,
			// even when another retained record uses a legacy Job decoder.
			if j.ID == v.JobID || j.PlanID == v.PlanID {
				return fail("files_receipt_invalid")
			}
			continue
		}
		count++
		keys := 0
		for key, id := range s.Keys {
			if id == j.ID {
				keys++
				prefix := j.Actor + ":k-"
				if !strings.HasPrefix(key, prefix) || !validWOLHex(strings.TrimPrefix(key, prefix), 32) {
					return fail("files_receipt_invalid")
				}
			}
		}
		if keys != 1 {
			return fail("files_receipt_invalid")
		}
		if !validFileInitializationJob(j) || j.ID != v.JobID || j.PlanID != v.PlanID || j.Version > s.Version || v.Phase == "initializing" && j.Status == "succeeded" {
			return fail("files_receipt_invalid")
		}
	}
	if count != 1 {
		return fail("files_receipt_invalid")
	}
	return nil
}

type fileInitializationApproval struct {
	plan      filebrowser.InitPlan
	principal Principal
}

func (g *Gateway) fileInitializationAuthorityLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if g.state.Identity == nil || p.Scoped || p.Role != "owner" {
		return fail("files_forbidden")
	}
	return nil
}
func (g *Gateway) fileRootAbsentLocked() error {
	root := filepath.Join(filepath.Dir(g.path), privateFileRootName)
	if e := localCheckAncestry(filepath.Dir(root), true); e != nil {
		return fail("files_storage_unavailable")
	}
	if _, e := os.Lstat(root); !os.IsNotExist(e) {
		return fail("files_storage_unavailable")
	}
	return nil
}
func (g *Gateway) PreviewFileBrowserInitialization(p Principal, version uint64) (filebrowser.InitPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return filebrowser.InitPlan{}, e
	}
	if g.state.WriteBlocked {
		return filebrowser.InitPlan{}, fail("files_storage_uncertain")
	}
	if g.state.PrivateFiles != nil {
		return filebrowser.InitPlan{}, fail("files_conflict")
	}
	if version != g.state.Version || version > filebrowser.MaxSafeInteger {
		return filebrowser.InitPlan{}, fail("files_conflict")
	}
	if e := g.fileRootAbsentLocked(); e != nil {
		return filebrowser.InitPlan{}, e
	}
	now := g.now().UTC()
	for id, a := range g.fileInitializationPlans {
		if !now.Before(a.plan.ExpiresAt) {
			delete(g.fileInitializationPlans, id)
		}
	}
	if len(g.fileInitializationPlans) >= 4 {
		return filebrowser.InitPlan{}, fail("files_busy")
	}
	plan := filebrowser.InitPlan{ID: NewID(), Operation: fileInitializeOperation, Version: version, IdentityVersion: g.state.Identity.Version(), StoreID: "fs-" + NewID()[:32], SchemaFloor: privateFilesSchema, ExpiresAt: now.Add(2 * time.Minute)}
	if p.authority.expires.Before(plan.ExpiresAt) {
		plan.ExpiresAt = p.authority.expires.UTC()
	}
	raw, _ := json.Marshal(plan)
	sum := sha256.Sum256(raw)
	plan.Digest = hex.EncodeToString(sum[:])
	if g.fileInitializationPlans == nil {
		g.fileInitializationPlans = map[string]fileInitializationApproval{}
	}
	g.fileInitializationPlans[plan.ID] = fileInitializationApproval{plan, p}
	return plan, nil
}
func (g *Gateway) CancelFileBrowserInitialization(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return e
	}
	a, ok := g.fileInitializationPlans[id]
	if !ok || !sameAccountPrincipal(a.principal, p) {
		return fail("files_conflict")
	}
	delete(g.fileInitializationPlans, id)
	return nil
}
func (g *Gateway) publicFileInitializationJob(j Job) Job {
	j = cloneJob(j)
	j.Actor = g.pseudonym("actor", j.Actor)
	j.Key = ""
	return j
}
func (g *Gateway) FileBrowserInitializationReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if j.Operation == fileInitializeOperation && j.PlanID == id && j.Actor == p.Actor {
			return g.publicFileInitializationJob(j), nil
		}
	}
	return Job{}, fail("files_not_found")
}
func (g *Gateway) ExecuteFileBrowserInitialization(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		g.mu.Unlock()
		return Job{}, fail("files_invalid")
	}
	index := p.Actor + ":" + key
	usedID, keyUsed := g.state.Keys[index]
	for _, j := range g.state.Jobs {
		if keyUsed && j.ID == usedID || j.Operation == fileInitializeOperation && j.PlanID == id {
			if j.Operation == fileInitializeOperation && j.PlanID == id && j.Actor == p.Actor && g.state.Keys[index] == j.ID {
				out := g.publicFileInitializationJob(j)
				g.mu.Unlock()
				return out, nil
			}
			g.mu.Unlock()
			return Job{}, fail("files_conflict")
		}
	}
	if keyUsed {
		g.mu.Unlock()
		return Job{}, fail("files_conflict")
	}
	a, ok := g.fileInitializationPlans[id]
	if !ok || !sameAccountPrincipal(a.principal, p) || !g.now().Before(a.plan.ExpiresAt) || a.plan.IdentityVersion != g.state.Identity.Version() || a.plan.Version != g.state.Version || g.state.PrivateFiles != nil {
		g.mu.Unlock()
		return Job{}, fail("files_conflict")
	}
	if e := g.fileRootAbsentLocked(); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	plan := a.plan
	j := Job{Operation: fileInitializeOperation, PlanID: id, ID: NewID(), Actor: p.Actor, Digest: plan.Digest, Status: "running", Version: g.state.Version, At: g.now().UTC()}
	guard := privateFilesGuard{1, plan.StoreID, "initializing", id, j.ID}
	next := clone(g.state)
	if next.Schema < privateFilesSchema {
		next.Schema = privateFilesSchema
	}
	persistedGuard := guard // expected guard must not alias authoritative RAM
	next.PrivateFiles = &persistedGuard
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	if len(next.Jobs) > 10000 || len(next.Keys) > 10000 || len(next.Audit) >= 20000 {
		g.mu.Unlock()
		return Job{}, fail("storage_limit")
	}
	if e := fileInitializationCapacity(next, j); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	delete(g.fileInitializationPlans, id)
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		out := g.publicFileInitializationJob(g.fileInitializationJobLocked(j.ID))
		g.mu.Unlock()
		return out, fail("files_storage_uncertain")
	}
	g.state = next
	g.invalidateFileAccessLocked()
	g.fileInitializationWorkers.Add(1)
	create := g.fileCreate
	if create == nil {
		create = CreatePrivateFileStorage
	}
	root := filepath.Join(filepath.Dir(g.path), privateFileRootName)
	g.mu.Unlock()
	defer g.fileInitializationWorkers.Done()
	// No identity/server lock covers directory, encoding, commit, inspection or Close.
	s, e := create(root)
	if e != nil {
		return g.publicFileInitializationJob(j), fail("files_storage_unavailable")
	}
	raw, e := filebrowser.InitialImage(plan.StoreID)
	if e == nil {
		var result filebrowser.CommitResult
		result, e = s.Commit(filebrowser.ImageIdentity{}, raw)
		if e == nil && !result.Durable {
			e = fail("files_storage_uncertain")
		}
	}
	if e == nil {
		var inspected filebrowser.Inspection
		inspected, e = filebrowser.Inspect(context.Background(), s, plan.StoreID)
		if e == nil && !inspected.Empty {
			e = fail("files_storage_unavailable")
		}
	}
	if closeErr := s.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return g.publicFileInitializationJob(j), fail("files_storage_unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// Admission is irrevocable; a later revoked session does not invalidate the
	// accepted operation. Only its own evidence and the current global fence do.
	if g.closed || g.state.WriteBlocked || g.state.PrivateFiles == nil || *g.state.PrivateFiles != guard || g.state.Keys[index] != j.ID || !reflect.DeepEqual(g.fileInitializationJobLocked(j.ID), j) {
		return g.publicFileInitializationJob(j), fail("files_storage_uncertain")
	}
	next = clone(g.state)
	next.PrivateFiles.Phase = "ready"
	terminal := j
	terminal.Status = "succeeded"
	for i := range next.Jobs {
		if next.Jobs[i].ID == j.ID {
			next.Jobs[i] = terminal
		}
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: fileInitializeOperation, Digest: j.Digest, Status: "succeeded", At: g.now().UTC()})
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(j.ID)), fail("files_storage_uncertain")
	}
	g.state = next
	g.invalidateFileAccessLocked()
	return g.publicFileInitializationJob(terminal), nil
}
func (g *Gateway) fileInitializationJobLocked(id string) Job {
	for _, j := range g.state.Jobs {
		if j.ID == id {
			return cloneJob(j)
		}
	}
	return Job{}
}

// Task4's live Store may only open this already-verified ready companion. This
// accessor holds no authority: it must be used under g.mu with fresh authorization.
func (g *Gateway) fileBrowserReadyStoreLocked() (string, bool) {
	v := g.state.PrivateFiles
	if g.closed || g.state.WriteBlocked || v == nil || v.Phase != "ready" {
		return "", false
	}
	j := g.fileInitializationJobLocked(v.JobID)
	return v.StoreID, j.Operation == fileInitializeOperation && j.PlanID == v.PlanID && validFileInitializationJob(j) && j.Status == "succeeded" && j.Code == ""
}

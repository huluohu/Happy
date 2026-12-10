package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/dlnaservice"
	"reflect"
	"time"
)

const dlnaFeatureSchema = 24
const dlnaStartOperation = "dlna.start"
const dlnaStopOperation = "dlna.stop"
const DLNAExactMembersMode = "exact-members"

// DLNAFolderScope is optional. Its absence retains the unchanged legacy
// flat or entire-folder agreement and its original digest bytes.
type DLNAFolderScope struct {
	Mode           string `json:"mode"`
	FolderID       string `json:"folderId"`
	FolderRevision uint64 `json:"folderRevision"`
}

func (scope DLNAFolderScope) valid() bool {
	return scope.Mode == DLNAExactMembersMode && validDLNAFolderID(scope.FolderID) &&
		scope.FolderRevision > 0 && scope.FolderRevision <= configurationMaxVersion
}

func (scope *DLNAFolderScope) UnmarshalJSON(raw []byte) error {
	type plain DLNAFolderScope
	var result plain
	fields := []string{"mode", "folderId", "folderRevision"}
	if _, err := wolExactObject(raw, fields, fields); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return err
	}
	if !DLNAFolderScope(result).valid() {
		return fail("dlna_invalid")
	}
	*scope = DLNAFolderScope(result)
	return nil
}

func copyDLNAFolderScope(scope *DLNAFolderScope) *DLNAFolderScope {
	if scope == nil {
		return nil
	}
	copy := *scope
	return &copy
}

func validDLNAFolderScope(scope *DLNAFolderScope, selected []DLNASelection) bool {
	return scope == nil || (scope.valid() && len(selected) > 0 && selected[0].FolderID == scope.FolderID)
}

type DLNASelection struct {
	FolderID string `json:"folderId,omitempty"`
	FileID   string `json:"fileId"`
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"`
	Title    string `json:"title"`
	MIME     string `json:"mime"`
}
type DLNADraft struct {
	Name        string             `json:"name"`
	Version     uint64             `json:"version"`
	Selections  []DLNASelection    `json:"selections"`
	Config      dlnaservice.Config `json:"config"`
	FolderScope *DLNAFolderScope   `json:"folderScope,omitempty"`
}
type DLNAReview struct {
	ID            string                 `json:"id"`
	Name          string                 `json:"name"`
	Operation     string                 `json:"operation"`
	Version       uint64                 `json:"version"`
	ConfigVersion uint64                 `json:"configVersion"`
	Digest        string                 `json:"digest"`
	Expires       time.Time              `json:"expires"`
	Selections    []DLNASelection        `json:"selections"`
	Resources     []dlnaservice.Resource `json:"resources"`
	Config        dlnaservice.Config     `json:"config"`
	FolderScope   *DLNAFolderScope       `json:"folderScope,omitempty"`
}
type DLNARecord struct {
	Name        string                 `json:"name"`
	Revision    uint64                 `json:"revision"`
	Enabled     bool                   `json:"enabled"`
	Selections  []DLNASelection        `json:"selections"`
	Resources   []dlnaservice.Resource `json:"resources"`
	Config      dlnaservice.Config     `json:"config"`
	Digest      string                 `json:"digest"`
	FolderScope *DLNAFolderScope       `json:"folderScope,omitempty"`
}
type dlnaDisk struct {
	Version  uint64       `json:"version"`
	Services []DLNARecord `json:"services"`
}
type DLNAServiceState struct {
	Selections  []DLNASelection    `json:"selections"`
	Config      dlnaservice.Config `json:"config"`
	Name        string             `json:"name"`
	Revision    uint64             `json:"revision"`
	Enabled     bool               `json:"enabled"`
	Runtime     string             `json:"runtime"`
	Address     string             `json:"address,omitempty"`
	Digest      string             `json:"digest"`
	FolderScope *DLNAFolderScope   `json:"folderScope,omitempty"`
}
type DLNAStatus struct {
	Version  uint64             `json:"version"`
	Services []DLNAServiceState `json:"services"`
}

func dlnaHash(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func dlnaRecordDigest(r DLNARecord) string {
	r.Enabled = false
	r.Revision = 0
	r.Digest = ""
	return dlnaHash(r)
}
func dlnaReviewDigest(r DLNAReview, recordDigest string) string {
	return dlnaHash(struct {
		Operation, Name, Digest string
		Version, ConfigVersion  uint64
	}{r.Operation, r.Name, recordDigest, r.Version, r.ConfigVersion})
}
func copyDLNARecord(r DLNARecord) DLNARecord {
	b, _ := json.Marshal(r)
	var out DLNARecord
	_ = json.Unmarshal(b, &out)
	return out
}
func copyDLNAReview(r DLNAReview) DLNAReview {
	b, _ := json.Marshal(r)
	var out DLNAReview
	_ = json.Unmarshal(b, &out)
	return out
}
func stateHasDLNA(s diskState) bool {
	if s.DLNA != nil {
		return true
	}
	for _, j := range s.Jobs {
		if j.Operation == dlnaStartOperation || j.Operation == dlnaStopOperation {
			return true
		}
	}
	return false
}
func validDLNASelections(v []DLNASelection) bool {
	if len(v) < 1 || len(v) > fileDLNASelectionLimit(v[0].FolderID) {
		return false
	}
	seen := map[string]bool{}
	for _, s := range v {
		if s.FolderID != v[0].FolderID || s.FolderID != "" && !validDLNAFolderID(s.FolderID) {
			return false
		}
		if len(s.FileID) != 34 || s.FileID[:2] != "f-" || !validWOLHex(s.FileID[2:], 32) || s.Revision < 1 || s.Revision > configurationMaxVersion || !validWOLHex(s.SHA256, 64) || s.Title == "" || len(s.Title) > 512 || seen[s.FileID] {
			return false
		}
		seen[s.FileID] = true
	}
	return true
}
func validateDLNAState(s diskState) error {
	if !stateHasDLNA(s) {
		return nil
	}
	if s.Schema < dlnaFeatureSchema || s.Identity == nil || s.DLNA == nil || s.DLNA.Version > configurationMaxVersion || s.DLNA.Services == nil || len(s.DLNA.Services) > 16 {
		return fail("dlna_state_invalid")
	}
	legacyReady := s.PrivateFiles != nil && s.PrivateFiles.Phase == "ready"
	// A folder-only instance can record a stale start before any service or
	// configuration revision exists. Only that exact terminal receipt shape
	// can account for an otherwise empty folder-only DLNA section.
	if !legacyReady && len(s.DLNA.Services) == 0 {
		stale := false
		for _, j := range s.Jobs {
			if j.Operation != dlnaStartOperation && j.Operation != dlnaStopOperation {
				continue
			}
			if j.Operation != dlnaStartOperation || j.Status != "failed" || j.Code != errDLNAFolderChanged.Error() || !validDLNAJob(j) {
				return fail("dlna_state_invalid")
			}
			stale = true
		}
		if s.DLNA.Version != 0 || !stale {
			return fail("dlna_state_invalid")
		}
	}
	seen := map[string]bool{}
	for _, r := range s.DLNA.Services {
		if !namePattern.MatchString(r.Name) || seen[r.Name] || r.Revision < 1 || r.Revision > s.DLNA.Version || !validDLNASelections(r.Selections) || !validDLNAFolderScope(r.FolderScope, r.Selections) || len(r.Resources) != len(r.Selections) || r.Digest != dlnaRecordDigest(r) {
			return fail("dlna_state_invalid")
		}
		if r.FolderScope != nil && !validDLNAExactMemberResources(r.Selections, r.Resources) {
			return fail("dlna_state_invalid")
		}
		// The independent enrolled folder source is opened and verified only
		// during an authorized operation, not while reading closed metadata.
		if r.Selections[0].FolderID == "" && !legacyReady {
			return fail("dlna_state_invalid")
		}
		seen[r.Name] = true
		c, e := dlnaservice.ResolveConfig(r.Config)
		if e != nil || !reflect.DeepEqual(c, r.Config) {
			return fail("dlna_state_invalid")
		}
		digest, e := dlnaservice.Digest(dlnaservice.Snapshot{ApprovalID: c.ApprovedShareID, Resources: r.Resources})
		if e != nil || digest != c.ApprovedDigest {
			return fail("dlna_state_invalid")
		}
		if c.Network != nil {
			fingerprint, e := dlnaservice.NetworkDigest(c)
			if e != nil || fingerprint != c.ApprovedNetworkDigest {
				return fail("dlna_state_invalid")
			}
		}
		for _, selection := range r.Selections {
			found := false
			for _, res := range r.Resources {
				if res.ID == selection.FileID && res.Title == selection.Title && res.MIME == selection.MIME && res.ETag == selection.SHA256 {
					found = true
				}
			}
			if !found {
				return fail("dlna_state_invalid")
			}
		}
	}
	return nil
}
func (v *DLNASelection) UnmarshalJSON(raw []byte) error {
	type plain DLNASelection
	fields := []string{"fileId", "revision", "sha256", "title", "mime"}
	if _, e := wolExactObject(raw, append(append([]string{}, fields...), "folderId"), fields); e != nil {
		return e
	}
	return json.Unmarshal(raw, (*plain)(v))
}
func (v *DLNARecord) UnmarshalJSON(raw []byte) error {
	type plain DLNARecord
	fields := []string{"name", "revision", "enabled", "selections", "resources", "config", "digest"}
	if _, e := wolExactObject(raw, append(append([]string{}, fields...), "folderScope"), fields); e != nil {
		return e
	}
	return json.Unmarshal(raw, (*plain)(v))
}
func (v *dlnaDisk) UnmarshalJSON(raw []byte) error {
	type plain dlnaDisk
	fields := []string{"version", "services"}
	if _, e := wolExactObject(raw, fields, fields); e != nil {
		return e
	}
	return json.Unmarshal(raw, (*plain)(v))
}
func (v *DLNADraft) UnmarshalJSON(raw []byte) error {
	type plain DLNADraft
	fields := []string{"name", "version", "selections", "config"}
	if _, e := wolExactObject(raw, append(append([]string{}, fields...), "folderScope"), fields); e != nil {
		return e
	}
	return json.Unmarshal(raw, (*plain)(v))
}

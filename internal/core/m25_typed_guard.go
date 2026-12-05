package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

const initialFolderPurpose = "files.initialize.folders"
const initialFolderGuardFormat = "folders-v3"

type initialFolderGuardBinding struct {
	OwnerID     string `json:"ownerId"`
	Epoch       string `json:"ownerEpoch"`
	StoreID     string `json:"storeId"`
	Incarnation string `json:"mediaIncarnation"`
}

// In this dormant codec these values are supplied independently of the raw
// candidate. The planned source would be the exact independently retained
// approval, its unique original admitted job, and the strict format inspector,
// not fields extracted from the candidate or an audit label.
type initialFolderGuardPlan struct {
	Purpose       string                    `json:"purpose"`
	Format        string                    `json:"format"`
	Binding       initialFolderGuardBinding `json:"binding"`
	PlanID        string                    `json:"planId"`
	JobID         string                    `json:"jobId"`
	StateVersion  uint64                    `json:"stateVersion"`
	BookVersion   uint64                    `json:"identityVersion"`
	AuthVersion   uint64                    `json:"authVersion"`
	IssuedAt      time.Time                 `json:"issuedAt"`
	ExpiresAt     time.Time                 `json:"expiresAt"`
	ExpectedMedia string                    `json:"expectedMedia"`
}

type initialFolderGuardJob struct {
	ID, PlanID, Purpose, OwnerID string
	StateVersion                 uint64
	PlanDigest, Status           string
	AdmittedAt                   time.Time
}

// No persisted management schema is assigned here. Closed static bytes model
// a new guard only for this reviewed, uncalled candidate codec.
type initialFolderGuard struct {
	Schema           int                       `json:"schema"`
	Format           string                    `json:"format"`
	Purpose          string                    `json:"purpose"`
	Binding          initialFolderGuardBinding `json:"binding"`
	PlanID           string                    `json:"planId"`
	JobID            string                    `json:"jobId"`
	Phase            string                    `json:"phase"`
	Status           string                    `json:"status"`
	StateVersion     uint64                    `json:"stateVersion"`
	BookVersion      uint64                    `json:"identityVersion"`
	AuthVersion      uint64                    `json:"authVersion"`
	PlanDigest       string                    `json:"planDigest"`
	MediaFingerprint string                    `json:"mediaFingerprint"`
}

// deriveInitialFolderGuard is only an expected description. In particular,
// a ready-shaped expectation authorizes no verdict before media observation.
func deriveInitialFolderGuard(book identity.Book, stateVersion uint64, plan initialFolderGuardPlan, jobs []initialFolderGuardJob, now time.Time) (initialFolderGuard, error) {
	refuse := func() (initialFolderGuard, error) { return initialFolderGuard{}, fail("files_storage_unavailable") }
	b := plan.Binding
	if plan.Purpose != initialFolderPurpose || plan.Format != initialFolderGuardFormat ||
		!validWOLHex(b.OwnerID, 64) || !validWOLHex(b.Epoch, 64) || b.Epoch != book.Epoch() ||
		!strings.HasPrefix(b.StoreID, "fs-") || !validWOLHex(b.StoreID[3:], 32) ||
		!strings.HasPrefix(b.Incarnation, "mi-") || !validWOLHex(b.Incarnation[3:], 32) ||
		!validWOLHex(plan.PlanID, 48) || !validWOLHex(plan.JobID, 48) || plan.PlanID == plan.JobID || !validWOLHex(plan.ExpectedMedia, 64) || plan.ExpectedMedia == strings.Repeat("0", 64) ||
		stateVersion > fb.MaxSafeInteger || stateVersion != plan.StateVersion || book.Version() != plan.BookVersion ||
		plan.IssuedAt.IsZero() || plan.IssuedAt.Location() != time.UTC || plan.ExpiresAt.Location() != time.UTC || !plan.IssuedAt.Before(plan.ExpiresAt) ||
		plan.ExpiresAt.Sub(plan.IssuedAt) > 2*time.Minute || len(jobs) != 1 {
		return refuse()
	}
	owner, err := book.Resolve(b.OwnerID, plan.AuthVersion)
	if err != nil || owner.Role != "owner" || owner.Scoped {
		return refuse()
	}
	planRaw, err := json.Marshal(plan)
	if err != nil {
		return refuse()
	}
	hash := sha256.Sum256(planRaw)
	j := jobs[0]
	if j.ID != plan.JobID || j.PlanID != plan.PlanID || j.Purpose != plan.Purpose || j.OwnerID != owner.ID ||
		j.StateVersion != plan.StateVersion || j.PlanDigest != hex.EncodeToString(hash[:]) ||
		j.AdmittedAt.Location() != time.UTC || j.AdmittedAt.Before(plan.IssuedAt) || !j.AdmittedAt.Before(plan.ExpiresAt) || j.AdmittedAt.After(now) {
		return refuse()
	}
	got := initialFolderGuard{
		Schema: 1, Format: plan.Format, Purpose: plan.Purpose, Binding: b, PlanID: plan.PlanID, JobID: plan.JobID,
		Status: j.Status, StateVersion: plan.StateVersion, BookVersion: plan.BookVersion, AuthVersion: plan.AuthVersion,
		PlanDigest: j.PlanDigest,
	}
	switch j.Status {
	case "running":
		if !now.Before(plan.ExpiresAt) {
			return refuse()
		}
		got.Phase = "initializing"
	case "succeeded":
		got.Phase, got.MediaFingerprint = "ready", plan.ExpectedMedia
	default:
		return refuse()
	}
	return got, nil
}

func exactInitialFolderGuard(raw []byte, expected initialFolderGuard) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	canonical, err := json.Marshal(expected)
	return err == nil && bytes.Equal(raw, canonical)
}

func validateInitialFolderGuard(raw []byte, book identity.Book, stateVersion uint64, plan initialFolderGuardPlan, jobs []initialFolderGuardJob, media *fb.Inspection, now time.Time) (initialFolderGuard, error) {
	refuse := func() (initialFolderGuard, error) { return initialFolderGuard{}, fail("files_storage_unavailable") }
	expected, err := deriveInitialFolderGuard(book, stateVersion, plan, jobs, now)
	if err != nil || !exactInitialFolderGuard(raw, expected) {
		return refuse()
	}
	if expected.Phase == "ready" && (media == nil || !media.Empty || media.Unresolved != 0 ||
		hex.EncodeToString(media.Fingerprint[:]) != expected.MediaFingerprint) || expected.Phase == "initializing" && media != nil {
		return refuse()
	}
	return expected, nil
}

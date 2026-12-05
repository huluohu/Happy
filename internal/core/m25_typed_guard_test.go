package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25TypedInitialGuard(t *testing.T) {
	book := fixtureIdentity(t)
	root := book.Accounts()[0]
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	hash := sha256.Sum256([]byte("independently observed canonical fresh media"))
	b := initialFolderGuardBinding{root.ID, book.Epoch(), "fs-" + strings.Repeat("1", 32), "mi-" + strings.Repeat("2", 32)}
	plan := initialFolderGuardPlan{
		Purpose: initialFolderPurpose, Format: initialFolderGuardFormat, Binding: b,
		PlanID: strings.Repeat("3", 48), JobID: strings.Repeat("4", 48),
		StateVersion: 7, BookVersion: book.Version(), AuthVersion: root.AuthVersion,
		IssuedAt: at, ExpiresAt: at.Add(time.Minute), ExpectedMedia: hex.EncodeToString(hash[:]),
	}
	digestRaw, _ := json.Marshal(plan)
	digest := sha256.Sum256(digestRaw)
	job := initialFolderGuardJob{plan.JobID, plan.PlanID, plan.Purpose, root.ID, plan.StateVersion, hex.EncodeToString(digest[:]), "succeeded", at.Add(time.Second)}
	observed := fb.Inspection{Fingerprint: hash, Empty: true}
	makeMarker := func(phase, status, fingerprint string) []byte {
		t.Helper()
		raw, e := json.Marshal(initialFolderGuard{1, plan.Format, plan.Purpose, b, plan.PlanID, plan.JobID, phase, status, plan.StateVersion, plan.BookVersion, plan.AuthVersion, job.PlanDigest, fingerprint})
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	ready := makeMarker("ready", "succeeded", plan.ExpectedMedia)
	preparing := makeMarker("initializing", "running", "")
	running := job
	running.Status = "running"
	// An already accepted terminal receipt can be inspected after the preview expires.
	if got, e := validateInitialFolderGuard(ready, book, 7, plan, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour)); e != nil || got.Phase != "ready" || got.Binding != b {
		t.Fatalf("ready projection: %+v %v", got, e)
	}
	if got, e := validateInitialFolderGuard(preparing, book, 7, plan, []initialFolderGuardJob{running}, nil, at.Add(2*time.Second)); e != nil || got.Phase != "initializing" || got.MediaFingerprint != "" {
		t.Fatalf("initializing proposal: %+v %v", got, e)
	}
	invalidMedia := observed
	invalidMedia.Fingerprint = [32]byte{42}
	dirty := observed
	dirty.Unresolved = 1
	staleAdmit := job
	staleAdmit.AdmittedAt = plan.ExpiresAt
	wrongDigest := job
	wrongDigest.PlanDigest = strings.Repeat("a", 64)
	wrongPurpose := plan
	wrongPurpose.Purpose = "files.initialize"
	staleBook := plan
	staleBook.BookVersion++
	mixed := bytes.Replace(ready, []byte(`"format":"folders-v3"`), []byte(`"format":"legacy","format":"folders-v3"`), 1)
	for _, tc := range []struct {
		name    string
		marker  []byte
		plan    initialFolderGuardPlan
		jobs    []initialFolderGuardJob
		media   *fb.Inspection
		now     time.Time
		version uint64
	}{
		{"mixed format marker", mixed, plan, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour), 7},
		{"wrong legacy plan purpose", ready, wrongPurpose, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour), 7},
		{"wrong receipt digest", ready, plan, []initialFolderGuardJob{wrongDigest}, &observed, at.Add(time.Hour), 7},
		{"stale book version", ready, staleBook, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour), 7},
		{"stale surveyed state", ready, plan, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour), 8},
		{"expired proposal", preparing, plan, []initialFolderGuardJob{running}, nil, plan.ExpiresAt, 7},
		{"stale admitted-at", ready, plan, []initialFolderGuardJob{staleAdmit}, &observed, at.Add(time.Hour), 7},
		{"duplicate relevant job", ready, plan, []initialFolderGuardJob{job, job}, &observed, at.Add(time.Hour), 7},
		{"ambiguous distinct terminal", ready, plan, []initialFolderGuardJob{job, running}, &observed, at.Add(time.Hour), 7},
		{"no receipt", ready, plan, nil, &observed, at.Add(time.Hour), 7},
		{"running not ready", ready, plan, []initialFolderGuardJob{running}, &observed, at.Add(time.Hour), 7},
		{"missing media", ready, plan, []initialFolderGuardJob{job}, nil, at.Add(time.Hour), 7},
		{"wrong observed media", ready, plan, []initialFolderGuardJob{job}, &invalidMedia, at.Add(time.Hour), 7},
		{"unresolved media", ready, plan, []initialFolderGuardJob{job}, &dirty, at.Add(time.Hour), 7},
		{"initializing cannot promote media", preparing, plan, []initialFolderGuardJob{running}, &observed, at.Add(2 * time.Second), 7},
		{"same bytes semantics noncanonical", append(bytes.Clone(ready), '\n'), plan, []initialFolderGuardJob{job}, &observed, at.Add(time.Hour), 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, e := validateInitialFolderGuard(tc.marker, book, tc.version, tc.plan, tc.jobs, tc.media, tc.now); e == nil || got != (initialFolderGuard{}) {
				t.Fatalf("refusal returned data: %+v %v", got, e)
			}
		})
	}
}

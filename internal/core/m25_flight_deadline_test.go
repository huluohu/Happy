package core

import (
	"bytes"
	"testing"
	"time"
)

func TestM25FolderExpiryDuringNativePreflight(t *testing.T) {
	g, p := fileInitializationGateway(t)
	raw := privateTestBytes(t, g.path)
	now := g.now().UTC()
	g.now = func() time.Time { return now }
	review, d, e := g.previewFreshFolderAdmission(p, g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	obs := 0
	got, e := g.admitFreshFolderSubject(p, review, d, func(a Principal) ([32]byte, error) {
		subject, err := g.freshFolderSubjectLocked(a)
		obs++
		now = review.plan.ExpiresAt
		return subject, err
	})
	if obs != 1 || e == nil || got != (initialFolderOwnerAdmission{}) || g.freshFolderFlight != nil {
		t.Fatal("expired in blocking read preflight admitted")
	}
	if !bytes.Equal(raw, privateTestBytes(t, g.path)) {
		t.Fatal("preflight wrote state")
	}
}

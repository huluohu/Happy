//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

type claimedFolderDispatchFixture struct {
	lease  *LocalIdentity
	review *initialFolderOwnerReview
	exact  initialFolderOwnerAdmission
}
type claimedFolderDispatchReply struct {
	Protocol string
	Job      string
	State    string
}

type noFolderBodyRead struct{ reads int }

func (b *noFolderBodyRead) Read([]byte) (int, error) { b.reads++; return 0, io.EOF }

// A real tagged in-process dispatcher for the existing owned native proof.
// Neither caller-supplied negotiation nor the body can choose a storage format,
// target or authority. There is no public router registration.
func (s *claimedFolderDispatchFixture) dispatch(ctx context.Context, p Principal, protocol []string, purpose string, handle *initialFolderOwnerReview, body io.Reader) (claimedFolderDispatchReply, error) {
	refuse := func(code string) (claimedFolderDispatchReply, error) { return claimedFolderDispatchReply{}, fail(code) }
	if s == nil || s.lease == nil || s.lease.g == nil || ctx.Err() != nil {
		return refuse("files_forbidden")
	}
	g := s.lease.g
	g.mu.Lock()
	allowed := g.fileInitializationAuthorityLocked(p) == nil && s.review != nil && sameAccountPrincipal(s.review.holder, p)
	g.mu.Unlock()
	if !allowed {
		return refuse("files_forbidden")
	}
	if len(protocol) != 1 || protocol[0] != "3" || purpose != initialFolderPurpose {
		return refuse("files_protocol_incompatible")
	}
	if handle != s.review || body == nil {
		return refuse("files_conflict")
	}
	raw, e := io.ReadAll(io.LimitReader(body, 257))
	if e != nil || len(raw) > 256 {
		return refuse("files_invalid")
	}
	var confirmation struct {
		ReviewDigest string `json:"reviewDigest"`
	}
	if json.Unmarshal(raw, &confirmation) != nil || !validWOLHex(confirmation.ReviewDigest, 64) {
		return refuse("files_invalid")
	}
	canonical, e := json.Marshal(confirmation)
	if e != nil || !bytes.Equal(raw, canonical) || confirmation.ReviewDigest != s.exact.ReviewDigest {
		return refuse("files_conflict")
	}
	if e = commitClaimedFolderFlightProof(ctx, s.lease, p, handle, confirmation.ReviewDigest, s.exact); e != nil {
		return refuse("files_storage_unavailable")
	}
	got, e := observeFolderTerminalProof(ctx, s.lease.root)
	if e != nil || got.Job != s.exact.Job.ID || got.Plan != s.exact.Plan.PlanID || got.Status != "succeeded" {
		return refuse("files_storage_unavailable")
	}
	return claimedFolderDispatchReply{"3", got.Job, got.Status}, nil
}

func TestM25ClaimedVersionDispatcher(t *testing.T) {
	ctx := context.Background()
	old, oldP := fileInitializationGateway(t)
	oldReceipt := fileInitRun(t, old, oldP)
	if oldReceipt.Operation != fileInitializeOperation || oldReceipt.Status != "succeeded" {
		t.Fatal("ordinary legacy initializer regressed")
	}
	seed, _ := fileInitializationGateway(t)
	seed.Close()
	c, e := OpenLocalIdentity(seed.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	g := c.g
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "version-dispatch")
	if e != nil {
		t.Fatal(e)
	}
	proposal, d, e := g.previewFreshFolderAdmission(p, g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	exact, e := g.admitFreshFolderInMemory(p, proposal, d)
	if e != nil {
		t.Fatal(e)
	}
	disp := &claimedFolderDispatchFixture{c, proposal, exact}
	baseline := privateTestBytes(t, g.path)
	for _, v := range [][]string{nil, {"1"}, {"2"}, {"3", "3"}, {" 3"}, {"3,2"}} {
		body := new(noFolderBodyRead)
		out, e := disp.dispatch(ctx, p, v, initialFolderPurpose, proposal, body)
		if e == nil || e.Error() != "files_protocol_incompatible" || out != (claimedFolderDispatchReply{}) || body.reads != 0 {
			t.Fatal("legacy mismatch read body or leaked result")
		}
	}
	legacy := new(noFolderBodyRead)
	if out, e := disp.dispatch(ctx, p, []string{"3"}, fileInitializeOperation, proposal, legacy); e == nil || e.Error() != "files_protocol_incompatible" || out != (claimedFolderDispatchReply{}) || legacy.reads != 0 {
		t.Fatal("legacy purpose crossed v3 admission")
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unbound-other-session")
	if e != nil {
		t.Fatal(e)
	}
	unbound := new(noFolderBodyRead)
	if out, e := disp.dispatch(ctx, other, []string{"3"}, initialFolderPurpose, proposal, unbound); e == nil || e.Error() != "files_forbidden" || out != (claimedFolderDispatchReply{}) || unbound.reads != 0 {
		t.Fatal("other session read or received result")
	}
	copy := *proposal
	copied := new(noFolderBodyRead)
	if out, e := disp.dispatch(ctx, p, []string{"3"}, initialFolderPurpose, &copy, copied); e == nil || out != (claimedFolderDispatchReply{}) || copied.reads != 0 {
		t.Fatal("copied handle reached body")
	}
	if !bytes.Equal(baseline, privateTestBytes(t, g.path)) {
		t.Fatal("dispatch denial wrote management bytes")
	}
	if _, e = os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
		t.Fatal("dispatch denial created native media")
	}
	body := `{"reviewDigest":"` + d + `"}`
	if out, e := disp.dispatch(ctx, p, []string{"3"}, initialFolderPurpose, proposal, strings.NewReader(body)); e != nil || out != (claimedFolderDispatchReply{"3", exact.Job.ID, "succeeded"}) {
		t.Fatal("explicit native owner dispatch did not return original terminal", e)
	}
	complete := privateTestBytes(t, g.path)
	repeated := new(noFolderBodyRead)
	if out, e := disp.dispatch(ctx, p, []string{"3"}, initialFolderPurpose, proposal, repeated); e == nil || out != (claimedFolderDispatchReply{}) || repeated.reads != 0 || !bytes.Equal(complete, privateTestBytes(t, g.path)) {
		t.Fatal("terminal replay consumed another body")
	}
}

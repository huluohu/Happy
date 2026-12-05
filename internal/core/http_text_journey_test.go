package core

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests stale/expired/changed approvals without waiting on wall-clock expiry or
// treating a client-mutated returned Plan as the server's approval authority.
func TestHTTPTextJourneyApprovalBoundaries(t *testing.T) {
	for _, mode := range []string{"expired", "stale", "other-session", "changed-returned-body", "idempotency"} {
		t.Run(mode, func(t *testing.T) {
			g, p := textGateway(t)
			s := textSpecFixture()
			s.Listen = freeAddress(t)
			s.HTTPText.Body = "exact-approved-LF\n"
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			before := textImage(t, g.state)
			switch mode {
			case "expired":
				g.now = func() time.Time { return plan.Expires }
				_, e = g.Execute(p, plan.ID, "expired-text")
				code(t, e, "approval_expired")
			case "stale":
				other := copySpec(s)
				other.Name = "another"
				capacityStopApply(t, g, p, other, "winning-edit")
				before = textImage(t, g.state)
				_, e = g.Execute(p, plan.ID, "stale-text")
				code(t, e, "config_conflict")
			case "other-session":
				other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "other-session")
				if e != nil {
					t.Fatal(e)
				}
				_, e = g.Execute(other, plan.ID, "other-text")
				code(t, e, "approval_binding")
			case "changed-returned-body":
				plan.After.HTTPText.Body = "client-mutated"
				s.HTTPText.Body = "caller-mutated"
				j, e := g.Execute(p, plan.ID, "immutable-text")
				if e != nil || j.Status != "succeeded" || g.state.Services[0].HTTPText.Body != "exact-approved-LF\n" {
					t.Fatal("caller changed approved data", e)
				}
				return
			case "idempotency":
				if _, e = g.Execute(p, plan.ID, "same-text-key"); e != nil {
					t.Fatal(e)
				}
				s.HTTPText.Body = "different-approved-LF\n"
				next, e := g.Preview(p, s)
				if e != nil {
					t.Fatal(e)
				}
				before = textImage(t, g.state)
				_, e = g.Execute(p, next.ID, "same-text-key")
				code(t, e, "idempotency_conflict")
			}
			if !bytes.Equal(before, textImage(t, g.state)) {
				t.Fatal("rejected approval mutated state")
			}
		})
	}
}
func TestHTTPTextJourneyRestartExactRepresentation(t *testing.T) {
	g, p := textGateway(t)
	s := textSpecFixture()
	s.Listen = freeAddress(t)
	s.Enabled = true
	s.HTTPText.Status = 410
	s.HTTPText.Body = "reopened-世界\n\t<& ${literal}\n"
	capacityStopApply(t, g, p, s, "before-restart")
	before := textImage(t, g.state)
	path := g.path
	g.Close()
	next, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	textCapacityServe(t, s)
	if next.state.Schema != 20 || !bytes.Equal(before, textImage(t, next.state)) {
		t.Fatal("restart changed configuration or original receipts")
	}
	fresh, e := next.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopen-owner")
	if e != nil {
		t.Fatal(e)
	}
	s.Enabled = false
	capacityStopApply(t, next, fresh, s, "after-restart-stop")
	capacityStopAssertClosed(t, s.Listen)
}
func TestHTTPTextCapacityFullTailCodec(t *testing.T) {
	book := fixtureIdentity(t)
	s := textDiskFixture(book, 20)
	s.Version, s.AppliedVersion = 128, 128
	for i := 0; i < 128; i++ {
		v := textSpecFixture()
		v.Name = fmt.Sprintf("text-%03d", i)
		v.Listen = fmt.Sprintf("127.0.0.1:%d", 20000+i)
		v.Enabled = true
		v.HTTPText.Body = fmt.Sprintf("original-%03d\n", i)
		s.Services = append(s.Services, v)
		s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: uint64(i), Services: []Spec{}})
	}
	original := clone(s).Services
	for i := 0; i < 128; i++ {
		old := s
		old.Services = make([]Spec, len(s.Services))
		for j, v := range s.Services {
			old.Services[j] = copySpec(v)
		}
		s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: s.Version, Services: old.Services})
		s.Services = append([]Spec{}, old.Services...)
		s.Services[i] = copySpec(s.Services[i])
		s.Services[i].Enabled = false
		s.Version++
		s.AppliedVersion = s.Version
	}
	if len(s.Snapshots) != 256 || !configurationHistoryValid(s) || stateCapacity(s) != nil {
		t.Fatal("valid 256-image fixture invalid")
	}
	raw := textImage(t, s)
	out, e := localDecodeState(raw)
	if e != nil {
		t.Fatal("valid tail codec", e)
	}
	for _, snap := range out.Snapshots[128:] {
		for i, svc := range snap.Services {
			enabled := copySpec(svc)
			enabled.Enabled = true
			if svc.HTTPText.Body != original[i].HTTPText.Body || digest(enabled) != digest(original[i]) {
				t.Fatal("tail content/digest changed")
			}
		}
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if e = save(path, s); e != nil {
		t.Fatal(e)
	}
	if e = writeIdentityMarker(path); e != nil {
		t.Fatal(e)
	}
	g, e := Open(path)
	if e != nil {
		t.Fatal("valid full tail reopen", e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "full-tail")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Preview(p, original[0]); e == nil {
		t.Fatal("256 history admitted restart")
	}
	bad := clone(s)
	bad.Snapshots = append(bad.Snapshots, ConfigSnapshot{Version: bad.Version, Services: bad.Services})
	bad.Version++
	bad.AppliedVersion = bad.Version
	if _, e = localDecodeState(textImage(t, bad)); e == nil {
		t.Fatal("257 snapshots accepted")
	}
	bad = clone(s)
	bad.Snapshots[150].Services[40].HTTPText.Body += "!"
	if _, e = localDecodeState(textImage(t, bad)); e == nil {
		t.Fatal("tail body edit accepted")
	}
}

// Optional export uses the real codec/save and real candidate reload. The only
// exported fixture is text-only. A private guard is NOT a full private tree.
func TestHTTPTextCandidateCodecFixtures(t *testing.T) {
	root := os.Getenv("HAPPY_HTTP_TEXT_FIXTURE_OUTPUT")
	if root == "" {
		root = t.TempDir()
	}
	book := fixtureIdentity(t)
	for _, kind := range []string{"text-current", "text-history"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(root, kind)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal("export target must be new", e)
			}
			path := filepath.Join(dir, "state.json")
			s := textDiskFixture(book, 20)
			v := textSpecFixture()
			v.Listen = freeAddress(t)
			v.Enabled = kind == "text-current"
			v.HTTPText.Body = "codec-generated-世界\n\t<& ${literal}\n"
			if kind == "text-current" {
				s.Services = []Spec{v}
			} else {
				s.Version, s.AppliedVersion = 1, 1
				s.Snapshots = []ConfigSnapshot{{Version: 0, Services: []Spec{v}}}
			}
			if e := save(path, s); e != nil {
				t.Fatal(e)
			}
			if e := writeIdentityMarker(path); e != nil {
				t.Fatal(e)
			}
			before, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			decoded, e := localDecodeState(before)
			if e != nil || !stateHasHTTPText(decoded) || decoded.Schema != 20 {
				t.Fatal("current decoder fixture", e)
			}
			g, e := Open(path)
			if e != nil {
				t.Fatal("candidate real reopen", e)
			}
			g.Close()
			after, e := os.ReadFile(path)
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("candidate rewrote fixture", e)
			}
			// Floor19 remains independent. This is an envelope/initializer check, not a
			// custody or native initializer execution claim.
			if privateFilesSchema != 19 {
				t.Fatal("private initializer floor changed")
			}
			guarded := textClone(t, s)
			textGuardFixture(&guarded)
			if _, e = localDecodeState(textImage(t, guarded)); e != nil {
				t.Fatal("text + guard codec", e)
			}
			if _, e = inspectFileCompanion(path, guarded); e == nil {
				t.Fatal("missing companion accepted")
			}
			if strings.Contains(string(after), "client-mutated") {
				t.Fatal("fixture contaminated")
			}
		})
	}
}

func TestHTTPTextJourneyStagedAuthRestartLocked(t *testing.T) {
	g, p := textGateway(t)
	g.accountPolicy = localPolicy(t)
	s := textSpecFixture()
	s.Listen = freeAddress(t)
	s.Enabled = true
	s.HTTPText.Body = "protected-text-private-sentinel"
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(p, plan.ID, "protected-text")
	if e != nil || j.Status != "succeeded" {
		t.Fatal("staged activation", e)
	}
	path := g.path
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	res, e := textClient(t).Get("http://" + s.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, e := io.ReadAll(res.Body)
	if e != nil || res.StatusCode != 503 || bytes.Contains(body, []byte(s.HTTPText.Body)) {
		t.Fatal("restart did not lock volatile auth", e)
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("restart rewrote credential-free state", e)
	}
	if bytes.Contains(after, []byte("correct horse synthetic business password")) {
		t.Fatal("staged credential persisted")
	}
}

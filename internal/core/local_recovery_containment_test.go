package core

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func localFixtureBytes(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	entries, e := os.ReadDir(directory)
	if e != nil {
		t.Fatal(e)
	}
	out := map[string][]byte{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(directory, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		out[entry.Name()] = raw
	}
	return out
}
func assertLocalFixtureUnchanged(t *testing.T, directory string, before map[string][]byte) {
	t.Helper()
	after := localFixtureBytes(t, directory)
	if len(before) != len(after) {
		t.Fatal("rejected recovery changed artifacts")
	}
	for name, raw := range before {
		if !bytes.Equal(raw, after[name]) {
			t.Fatal("rejected recovery changed private artifact", name)
		}
	}
}
func TestLocalCustodyCannotResetEnrolledOwnerWithoutIndependentProof(t *testing.T) {
	directory := localPrivateDir(t)
	path := filepath.Join(directory, "state.json")
	book := fixtureIdentity(t)
	s := diskState{State: State{Schema: 3, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Identity: &book, Keys: map[string]string{}}
	if e := save(path, s); e != nil {
		t.Fatal(e)
	}
	if e := writeIdentityMarker(path); e != nil {
		t.Fatal(e)
	}
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	before := localFixtureBytes(t, directory)
	p, e := c.Preview(LocalIdentityDraft{Operation: "recover", Username: "fixture-owner"}, localSyntheticPassword)
	// Controlled reproduction: the old implementation really reset this synthetic
	// password without ever receiving the current password. No production data.
	if e == nil {
		_, e = c.Execute(p.ID, true)
	}
	assertLocalFixtureUnchanged(t, directory, before)
	if e == nil || e.Error() != "local_recovery_authorization_required" {
		t.Fatal("custody authorized reset without independent proof", e)
	}
	if c.approval != nil {
		t.Fatal("refusal retained recovery authority")
	}
}
func TestLocalCustodyCannotResumeUnsignedInterruptedIdentity(t *testing.T) {
	for _, stage := range []string{"journal", "state"} {
		t.Run(stage, func(t *testing.T) {
			directory := localPrivateDir(t)
			path := filepath.Join(directory, "state.json")
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Synthetic owner"}, localSyntheticPassword)
			if e != nil {
				t.Fatal(e)
			}
			c.fault = func(at string) error {
				if at == stage {
					return errors.New("synthetic interrupted initial enrollment")
				}
				return nil
			}
			if _, e = c.Execute(p.ID, true); e == nil {
				t.Fatal("fixture did not interrupt")
			}
			c.Close()
			before := localFixtureBytes(t, directory)
			r, e := OpenLocalIdentity(path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			p, e = r.Preview(LocalIdentityDraft{Operation: "resume"}, "")
			if e == nil {
				_, e = r.Execute(p.ID, true)
			}
			assertLocalFixtureUnchanged(t, directory, before)
			if e == nil || e.Error() != "local_recovery_authorization_required" {
				t.Fatal("unsigned journal authorized resume", e)
			}
			if g, e := Open(path); e == nil {
				g.Close()
				t.Fatal("pending identity became ordinary startup")
			}
		})
	}
}
func TestLocalRecoveryFileRefusesBeforeSecretRead(t *testing.T) {
	c, e := OpenLocalIdentity(filepath.Join(localPrivateDir(t), "state.json"), localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for _, operation := range []string{"recover", "resume"} {
		if _, e := c.PreviewFile(operation, "nonexistent-private-input"); e == nil || e.Error() != "local_recovery_authorization_required" {
			t.Fatal("unqualified action attempted input read", operation, e)
		}
	}
}
func TestLocalExecuteRejectsUnqualifiedHistoricalOperation(t *testing.T) {
	directory := localPrivateDir(t)
	c, e := OpenLocalIdentity(filepath.Join(directory, "state.json"), localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Synthetic owner"}, localSyntheticPassword)
	if e != nil {
		t.Fatal(e)
	}
	before := localFixtureBytes(t, directory)
	c.approval.plan.Operation = "identity.local_resume"
	if _, e = c.Execute(p.ID, true); e == nil || e.Error() != "local_recovery_authorization_required" {
		t.Fatal("execute lacks independent operation fence", e)
	}
	if c.approval != nil {
		t.Fatal("rejected historical approval retained")
	}
	assertLocalFixtureUnchanged(t, directory, before)
}

//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25ExplicitReadOnlyStartup(t *testing.T) {
	ctx := context.Background()
	legacy, lp := fileInitializationGateway(t)
	if proof := fileInitRun(t, legacy, lp); proof.Status != "succeeded" {
		t.Fatal("legacy behavior changed")
	}
	legacy.Close()
	if view, e := Open(legacy.path); e != nil {
		t.Fatal(e)
	} else {
		view.Close()
	}
	if got, e := openFolderReadOnlyStartup(ctx, filepath.Dir(legacy.path), sha256.Sum256([]byte("independent wrong evidence"))); e == nil || got != nil {
		t.Fatal("legacy opened in candidate read-only mode")
	}
	seed, _ := fileInitializationGateway(t)
	seed.Close()
	c, e := OpenLocalIdentity(seed.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	g := c.g
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "explicit owned candidate start")
	if e != nil {
		t.Fatal(e)
	}
	preview, d, e := g.previewFreshFolderAdmission(p, g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	admitted, e := g.admitFreshFolderInMemory(p, preview, d)
	if e != nil {
		t.Fatal(e)
	}
	if e = commitClaimedFolderFlightProof(ctx, c, p, preview, d, admitted); e != nil {
		t.Fatal(e)
	}
	ended, e := observeFolderTerminalProof(ctx, c.root)
	if e != nil || ended.Job != admitted.Job.ID {
		t.Fatal("unverified original terminal")
	}
	dir := c.directory
	index := filepath.Join(dir, privateFileRootName, "index.json")
	main, media := privateTestBytes(t, g.path), privateTestBytes(t, index)
	manifest := folderReadStartupManifest{1, "fresh-v3-read-only", admitted.Plan.Binding, sha256.Sum256(main), d, ended}
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	config := filepath.Join(dir, folderReadStartupManifestName)
	privateTestWrite(t, config, raw)
	approved := sha256.Sum256(raw)
	if got, e := openFolderReadOnlyStartup(ctx, dir, approved); e == nil || got != nil {
		t.Fatal("candidate ignored active original lock")
	}
	c.Close()
	// Explicit trusted digest is external to the manifest file under inspection.
	for _, wrong := range [][32]byte{{}, sha256.Sum256([]byte("wrong approval"))} {
		if got, e := openFolderReadOnlyStartup(ctx, dir, wrong); e == nil || got != nil {
			t.Fatal("missing/foreign provenance booted")
		}
	}
	lease, e := openFolderReadOnlyStartup(ctx, dir, approved)
	if e != nil || lease.manifest != manifest {
		t.Fatal("exact explicit read-only selection failed", e)
	}
	if got, e := lease.inspect(ctx); e != nil || got != manifest {
		t.Fatal("held exact read-only recheck", e)
	}
	terminalFrame := folderMainTerminalProof{}
	if json.Unmarshal(main, &terminalFrame) != nil {
		t.Fatal("fixture main")
	}
	origin, e := observeFolderMainPreparation(terminalFrame.Prepare)
	if e != nil {
		t.Fatal(e)
	}
	state, e := localDecodeState(origin.Base)
	if e != nil {
		t.Fatal(e)
	}
	live := &Gateway{state: state, now: time.Now}
	defer live.Close()
	owner, e := live.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "readiness fresh owner")
	if e != nil {
		t.Fatal(e)
	}
	holder, e := pinFolderReadiness(ctx, lease, live)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := holder.project(ctx, owner); e != nil || got != (folderReadiness{3, "read-only", folderReadStartupResult{"root", 1}}) {
		t.Fatal("held authorized root absent", e)
	}
	// Split-phase deterministic interleave: the check itself reads actual held
	// native bytes. The fresh owner grant is retired before final publication.
	if !holder.authorized(owner) {
		t.Fatal("no initial scope")
	}
	checked, e := holder.lease.inspect(ctx)
	if e != nil {
		t.Fatal(e)
	}
	live.RevokeAccountSession(owner)
	if got, e := holder.complete(ctx, owner, checked); e == nil || got != (folderReadiness{}) {
		t.Fatal("retired authority published readiness")
	}
	if got, e := holder.project(ctx, owner); e == nil || got != (folderReadiness{}) {
		t.Fatal("retired authority still served")
	}
	fresh, e := live.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh exact authority")
	if e != nil {
		t.Fatal(e)
	}
	copied := *holder
	if got, e := copied.project(ctx, fresh); e == nil || got != (folderReadiness{}) {
		t.Fatal("copied holder served")
	}
	live.mu.Lock()
	live.state.Version++
	live.mu.Unlock()
	if got, e := holder.complete(ctx, fresh, checked); e == nil || got != (folderReadiness{}) {
		t.Fatal("changed management generation published readiness")
	}
	live.mu.Lock()
	live.state.Version--
	live.mu.Unlock()
	lease.Close()
	if got, e := holder.project(ctx, owner); e == nil || got != (folderReadiness{}) {
		t.Fatal("closed holder served")
	}
	broken := append(bytes.TrimSuffix(bytes.Clone(raw), []byte("}")), []byte(`,"schema":1}`)...)
	privateTestWrite(t, config, broken)
	if got, e := openFolderReadOnlyStartup(ctx, dir, sha256.Sum256(broken)); e == nil || got != nil {
		t.Fatal("duplicate canonical manifest selected")
	}
	privateTestWrite(t, config, raw)
	nativeLegacy, e := fb.InitialImage(admitted.Plan.Binding.StoreID)
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, index, nativeLegacy)
	if got, e := openFolderReadOnlyStartup(ctx, dir, approved); e == nil || got != nil || !bytes.Equal(nativeLegacy, privateTestBytes(t, index)) {
		t.Fatal("mixed media or fallback selected")
	}
	privateTestWrite(t, index, media)
	journal := filepath.Join(dir, localJournalName)
	privateTestWrite(t, journal, []byte("owned unresolved case"))
	if got, e := openFolderReadOnlyStartup(ctx, dir, approved); e == nil || got != nil {
		t.Fatal("pending management selected")
	}
	if e = os.Remove(journal); e != nil {
		t.Fatal(e)
	}
	if _, e = load(g.path); e == nil {
		t.Fatal("default management decoder selected prospective envelope")
	}
	if !bytes.Equal(main, privateTestBytes(t, g.path)) || !bytes.Equal(media, privateTestBytes(t, index)) || !bytes.Equal(raw, privateTestBytes(t, config)) {
		t.Fatal("read-only candidate changed state")
	}
	// The explicit branch is not registered as a public flag. Exact startup
	// helper obtains new real enrolled authority from guarded owned input.
	ownerInput := filepath.Join(localPrivateDir(t), "owner-login.json")
	privateTestWrite(t, ownerInput, []byte(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`))
	explicit := &folderReadStartupSelection{dir, approved, ownerInput}
	if used, out, e := dispatchReadOnlyFolderStartup(ctx, nil); used || e != nil || out != (folderReadStartupResult{}) {
		t.Fatal("opt-out intercepted default startup")
	}
	used, out, e := dispatchReadOnlyFolderStartup(ctx, explicit)
	encoded, _ := json.Marshal(out)
	if e != nil || !used || string(encoded) != `{"root":"root","revision":1}` {
		t.Fatal("successful candidate didn't emit minimal fresh owner root", e)
	}
	bad := *explicit
	bad.approved[0] ^= 1
	for _, v := range []*folderReadStartupSelection{&bad, {dir, approved, ""}} {
		if used, out, e := dispatchReadOnlyFolderStartup(ctx, v); !used || e == nil || out != (folderReadStartupResult{}) {
			t.Fatal("explicit wrong context fell through or exposed view")
		}
	}
	privateTestWrite(t, ownerInput, []byte(`{"username":"fixture-owner","password":"wrong synthetic password"}`))
	if used, out, e := dispatchReadOnlyFolderStartup(ctx, explicit); !used || e == nil || out != (folderReadStartupResult{}) {
		t.Fatal("old or wrong authority returned root without new valid password")
	}
	privateTestWrite(t, ownerInput, []byte(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`))
	privateTestWrite(t, journal, []byte("owned unresolved"))
	if used, out, e := dispatchReadOnlyFolderStartup(ctx, explicit); !used || e == nil || out != (folderReadStartupResult{}) {
		t.Fatal("pending authority returned view")
	}
	if e = os.Remove(journal); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(main, privateTestBytes(t, g.path)) || !bytes.Equal(media, privateTestBytes(t, index)) || !bytes.Equal(raw, privateTestBytes(t, config)) {
		t.Fatal("foreground selection altered custody")
	}

}

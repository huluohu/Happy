//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func dispatchMovedReadFixture(ctx context.Context, dir, ownedInput string, approved [32]byte, format fb.NativeCombinedMoveFormat, known fb.NativeCombinedMoveReceipt) (fb.NativeMovedFixtureView, error) {
	deny := func() (fb.NativeMovedFixtureView, error) {
		return fb.NativeMovedFixtureView{}, fail("files_storage_unavailable")
	}
	if ctx.Err() != nil || approved == ([32]byte{}) || known.Status != "committed" {
		return deny()
	}
	x, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return deny()
	}
	defer x.Close()
	lock, e := existingFolderReadLock(x)
	if e != nil {
		return deny()
	}
	defer lock.Close()
	held := func() bool {
		actual, e := x.Stat(".")
		named, ne := os.Lstat(x.Name())
		pinned, pe := lock.Stat()
		lockName, le := x.Lstat("state.json.lock")
		_, je := x.Lstat(localJournalName)
		return e == nil && ne == nil && pe == nil && le == nil && os.IsNotExist(je) && os.SameFile(actual, named) &&
			privateFileDirectory(named) && os.SameFile(pinned, lockName) && localPrivateFile(lock, pinned) && localCheckAncestry(x.Name(), false) == nil
	}
	if !held() {
		return deny()
	}
	raw, e := localRead(x, movedReadManifestName, 8192)
	if e != nil || sha256.Sum256(raw) != approved {
		return deny()
	}
	var m movedReadManifest
	if json.Unmarshal(raw, &m) != nil || m.Mode != "moved-v3-read-only" || m.MoveID != known.ID || m.Init.Status != "succeeded" {
		return deny()
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, raw) {
		return deny()
	}
	main, e := localRead(x, "state.json", stateMaxBytes)
	defer clear(main)
	marker, me := localRead(x, "state.json.identity-required", 128)
	if e != nil || me != nil || sha256.Sum256(main) != m.Main || string(marker) != identityMarker {
		return deny()
	}
	var terminal folderMainTerminalProof
	if json.Unmarshal(main, &terminal) != nil || terminal.Receipt != m.Init {
		return deny()
	}
	prep, e := observeFolderMainPreparation(terminal.Prepare)
	stamp, se := time.Parse(folderCompletionStamp, terminal.Receipt.Finished)
	if e != nil || se != nil || !stamp.After(prep.Job.AdmittedAt) || prep.Plan.Binding != m.Binding || prep.Consent == nil || prep.Consent.ReviewDigest != m.Review {
		return deny()
	}
	exact, e := json.Marshal(folderTerminalProofEnvelope(terminal.Prepare, prep, stamp.Format(folderCompletionStamp)))
	defer clear(exact)
	if e != nil || !bytes.Equal(main, exact) {
		return deny()
	}
	state, e := localDecodeState(prep.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		return deny()
	}
	read := func() (fb.NativeMovedFixtureView, error) {
		verify := func() bool {
			config, ce := localRead(x, movedReadManifestName, 8192)
			from, fe := localRead(x, "state.json", stateMaxBytes)
			defer clear(from)
			mark, ke := localRead(x, "state.json.identity-required", 128)
			return ce == nil && fe == nil && ke == nil && bytes.Equal(config, raw) && bytes.Equal(from, main) && bytes.Equal(mark, marker) && held()
		}
		if !verify() {
			return deny()
		}
		path := filepath.Join(x.Name(), privateFileRootName)
		before, e := os.Lstat(path)
		if e != nil {
			return deny()
		}
		read, e := OpenPrivateFileInspection(path)
		if e != nil {
			return deny()
		}
		out, e := format.InspectMovedView(ctx, read, m.Current, known)
		ce := read.Close()
		after, ae := os.Lstat(path)
		if e != nil || ce != nil || ae != nil || !privateFileSame(before, after) || !verify() {
			return deny()
		}
		return out, nil
	}
	if _, e = read(); e != nil {
		return deny()
	}
	input, e := readLocalPrivateInput(ownedInput, 2048)
	defer clear(input)
	keys := []string{"username", "password"}
	if e != nil {
		return deny()
	}
	if _, e = wolExactObject(input, keys, keys); e != nil {
		return deny()
	}
	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(input, &creds) != nil {
		return deny()
	}
	auth := &Gateway{state: state, now: time.Now}
	defer auth.Close()
	actor, e := auth.AuthenticateIdentity(creds.Username, creds.Password, NewID())
	creds.Password = ""
	clear(input)
	if e != nil || actor.Actor != m.Binding.OwnerID || actor.IdentityEpoch != m.Binding.Epoch || actor.Role != "owner" || actor.Scoped {
		return deny()
	}
	out, e := read()
	if e != nil || auth.CheckPrincipal(actor) != nil || ctx.Err() != nil {
		return deny()
	}
	return out, nil
}

package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Explicit internal startup selection only. No public flags or request can
// construct this selection, and no listener or writer is started in this branch.
type folderReadStartupSelection struct {
	directory           string
	approved            [32]byte
	ownedCredentialPath string
}

type folderReadStartupResult struct {
	Root     string `json:"root"`
	Revision uint64 `json:"revision"`
}

// dispatchReadOnlyFolderStartup is private and cmd-equivalent: opt-out neither
// reads nor selects any data and leaves ordinary launch to the caller.
func dispatchReadOnlyFolderStartup(ctx context.Context, explicit *folderReadStartupSelection) (bool, folderReadStartupResult, error) {
	if explicit == nil {
		return false, folderReadStartupResult{}, nil
	}
	refuse := func() (bool, folderReadStartupResult, error) {
		return true, folderReadStartupResult{}, fail("files_storage_unavailable")
	}
	if explicit.ownedCredentialPath == "" || ctx.Err() != nil {
		return refuse()
	}
	lease, e := openFolderReadOnlyStartup(ctx, explicit.directory, explicit.approved)
	if e != nil {
		return refuse()
	}
	defer lease.Close()
	// Reconstitute only the exact independently pinned enrolled book for this
	// operation. Do not open the old runtime, reuse sessions, or create a writer.
	raw, e := localRead(lease.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != lease.manifest.Main {
		return refuse()
	}
	var terminal folderMainTerminalProof
	if json.Unmarshal(raw, &terminal) != nil {
		return refuse()
	}
	prior, e := observeFolderMainPreparation(terminal.Prepare)
	if e != nil || prior.Plan.Binding != lease.manifest.Binding {
		return refuse()
	}
	state, e := localDecodeState(prior.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		return refuse()
	}

	input, e := readLocalPrivateInput(explicit.ownedCredentialPath, 2048)
	defer clear(input)
	if e != nil {
		return refuse()
	}
	keys := []string{"username", "password"}
	if _, e = wolExactObject(input, keys, keys); e != nil {
		return refuse()
	}
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(input, &credentials) != nil || credentials.Username == "" || credentials.Password == "" {
		return refuse()
	}
	auth := &Gateway{state: state, now: time.Now}
	defer auth.Close()
	p, e := auth.AuthenticateIdentity(credentials.Username, credentials.Password, NewID())
	credentials.Password = ""
	clear(input)
	if e != nil {
		return refuse()
	}
	eligible := func() bool {
		auth.mu.Lock()
		defer auth.mu.Unlock()
		return auth.fileInitializationAuthorityLocked(p) == nil && p.Actor == lease.manifest.Binding.OwnerID && p.IdentityEpoch == lease.manifest.Binding.Epoch
	}
	if !eligible() {
		return refuse()
	}
	checked, e := lease.inspect(ctx)
	if e != nil || checked != lease.manifest || !eligible() || ctx.Err() != nil {
		return refuse()
	}
	// This format only qualifies a canonical, empty namespace. No other data
	// is supplied by this one-time startup dispatch.
	return true, folderReadStartupResult{"root", 1}, nil
}

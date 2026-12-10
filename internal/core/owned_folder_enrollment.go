package core

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"

	fb "happy.local/happy/internal/filebrowser"
)

const ownedFolderRegistrationName = "file-folders-enrolled-v1.json"
const ownedFolderRootName = "private-folders-v1"

// The old format omits MediaRoot. That encoding and its previous paths
// remain valid even when a separate mount is newly attached.
type ownedFolderRegistration struct {
	fb.FolderBinding
	MediaRoot string `json:"mediaRoot,omitempty"`
}

func decodeOwnedFolderRegistration(raw []byte) (ownedFolderRegistration, bool) {
	var b ownedFolderRegistration
	if json.Unmarshal(raw, &b) != nil || b.Store == "" || b.Owner == "" || b.Epoch == "" {
		return b, false
	}
	canonical, err := json.Marshal(b)
	return b, err == nil && bytes.Equal(raw, canonical)
}

func (b ownedFolderRegistration) mediaPath(stateDir string) (string, error) {
	parent := filepath.Join(stateDir, ownedFolderRootName)
	if b.MediaRoot != "" {
		if _, err := checkMountedFolderRoot(stateDir, b.MediaRoot); err != nil {
			return "", err
		}
		parent = b.MediaRoot
	}
	return filepath.Join(parent, privateFileRootName), nil
}

// WithEnrolledFolderMedia is the ordinary single-flight entry point. Native
// file handles stay exclusive across open, action and close; a request cannot
// carry the medium outside the callback.
func (g *Gateway) WithEnrolledFolderMedia(ctx context.Context, p Principal, action func(*fb.FolderMedia, fb.Access) error) (err error) {
	if action == nil || ctx.Err() != nil {
		return fileError("files_expired")
	}
	if !g.enrolledFolderControl.TryLock() {
		return fileError("files_busy")
	}
	defer g.enrolledFolderControl.Unlock()
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return fileError("files_storage_unavailable")
	}
	g.fileBrowserWorkers.Add(1)
	g.mu.Unlock()
	defer g.fileBrowserWorkers.Done()
	volume, access, err := g.openEnrolledFolderMedia(ctx, p)
	if err != nil {
		return err
	}
	defer func() {
		access.Close()
		if e := volume.Close(); e != nil && err == nil {
			err = fileError("files_storage_uncertain")
		}
	}()
	return action(volume, access)
}

// A local registration is read by this factory, never inferred from an
// ordinary request or catalog bytes. There is no auto-enrollment or fallback.
func (g *Gateway) openEnrolledFolderMedia(parent context.Context, p Principal) (*fb.FolderMedia, fb.Access, error) {
	g.mu.Lock()
	if g.fileInitializationAuthorityLocked(p) != nil || !p.authority.issued {
		g.mu.Unlock()
		return nil, nil, fileError("files_forbidden")
	}
	directory := filepath.Dir(g.path)
	ctx, cancel := context.WithCancel(parent)
	a := &enrolledFolderAccess{gateway: g, principal: p, version: g.state.Identity.Version(), session: p.authority.id, ctx: ctx, cancel: cancel}
	g.mu.Unlock()
	ok := false
	defer func() {
		if !ok {
			a.Close()
		}
	}()

	bad := func() (*fb.FolderMedia, fb.Access, error) { return nil, nil, fileError("files_storage_unavailable") }
	manifest := filepath.Join(directory, ownedFolderRegistrationName)
	raw, err := readLocalPrivateInput(manifest, 4096)
	if err != nil {
		return bad()
	}
	defer clear(raw)
	b, valid := decodeOwnedFolderRegistration(raw)
	if !valid || b.Owner != a.OwnerID() || b.Epoch != a.IdentityEpoch() {
		return bad()
	}
	a.registration = manifest
	a.binding = b
	mediaPath, err := b.mediaPath(directory)
	if err != nil {
		return bad()
	}
	native, err := openPrivateFileStorage(mediaPath)
	if err != nil {
		return bad()
	}
	volume, err := fb.OpenFolderMediaContext(ctx, native, b.FolderBinding)
	if err != nil {
		_ = native.Close()
		return bad()
	}
	if err := a.Check(); err != nil {
		_ = volume.Close()
		return nil, nil, err
	}
	a.storage = native
	ok = true
	return volume, a, nil
}

type enrolledFolderAccess struct {
	gateway      *Gateway
	principal    Principal
	version      uint64
	session      string
	registration string
	binding      ownedFolderRegistration
	storage      *privateFileStorage
	ctx          context.Context
	cancel       context.CancelFunc
}

var _ fb.Access = (*enrolledFolderAccess)(nil)

func (a *enrolledFolderAccess) OwnerID() string          { return a.principal.Actor }
func (a *enrolledFolderAccess) IdentityEpoch() string    { return a.principal.IdentityEpoch }
func (a *enrolledFolderAccess) IdentityVersion() uint64  { return a.version }
func (a *enrolledFolderAccess) SessionBinding() string   { return a.session }
func (a *enrolledFolderAccess) Context() context.Context { return a.ctx }
func (a *enrolledFolderAccess) Close()                   { a.cancel() }

func (a *enrolledFolderAccess) authorizedLocked() bool {
	g := a.gateway
	return a.ctx.Err() == nil && g.fileInitializationAuthorityLocked(a.principal) == nil && a.principal.authority.issued &&
		g.state.Identity.Version() == a.version
}

func (a *enrolledFolderAccess) sameRegistration() bool {
	raw, err := readLocalPrivateInput(a.registration, 4096)
	if err != nil {
		return false
	}
	defer clear(raw)
	expected, err := json.Marshal(a.binding)
	if err != nil || !bytes.Equal(raw, expected) {
		return false
	}
	_, err = a.binding.mediaPath(filepath.Dir(a.registration))
	return err == nil
}

func (a *enrolledFolderAccess) Check() error {
	g := a.gateway
	g.mu.Lock()
	ok := a.authorizedLocked()
	g.mu.Unlock()
	if !ok {
		return fileError("files_forbidden")
	}
	if !a.sameRegistration() {
		return fileError("files_storage_unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.authorizedLocked() {
		return fileError("files_forbidden")
	}
	return nil
}

func (a *enrolledFolderAccess) AdmitMutation(callback func() error) error {
	if callback == nil {
		return fileError("files_forbidden")
	}
	if err := a.Check(); err != nil {
		return err
	}
	g := a.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.authorizedLocked() {
		return fileError("files_forbidden")
	}
	// No storage I/O occurs inside the callback while identity is locked.
	return callback()
}

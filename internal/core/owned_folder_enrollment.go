package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	fb "happy.local/happy/internal/filebrowser"
)

const ownedFolderRegistrationName = "file-folders-enrolled-v1.json"
const ownedFolderRootName = "private-folders-v1"

var errOwnedFolderReadOnly = errors.New("folders_media_mount_read_only")

func (b ownedFolderRegistration) nativeMediaPin(stateDir string) (func(*os.File) error, error) {
	if !b.validLargeMediaProfile() {
		return nil, fail("folders_media_mount_unavailable")
	}
	if b.LargeMediaProfile == ownedFolderLargeMediaV1 {
		return ownedFolderNativeMediaPin(stateDir, b.MediaRoot)
	}
	return nil, nil
}

func (b ownedFolderRegistration) mediaPath(stateDir string) (string, error) {
	if !b.validLargeMediaProfile() {
		return "", fail("folders_media_mount_unavailable")
	}
	parent := filepath.Join(stateDir, ownedFolderRootName)
	if b.MediaRoot != "" {
		media, err := checkMountedFolderRoot(stateDir, b.MediaRoot)
		if err != nil && !errors.Is(err, errOwnedFolderReadOnly) {
			return "", err
		}
		if b.LargeMediaProfile == ownedFolderLargeMediaV1 {
			app, err := os.Stat(stateDir)
			if err != nil || !ownedFolderSeparateDevices(app, media) {
				return "", fail("folders_media_mount_unavailable")
			}
		}
		if err != nil {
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
	native, a, err := g.openEnrolledFolderInputs(parent, p)
	if err != nil {
		return nil, nil, err
	}
	volume, err := fb.OpenFolderMediaContext(a.ctx, native, a.binding.FolderBinding)
	if err != nil {
		_ = native.Close()
		a.Close()
		return nil, nil, fileError("files_storage_unavailable")
	}
	if err := a.Check(); err != nil {
		_ = volume.Close()
		a.Close()
		return nil, nil, err
	}
	a.storage = native
	return volume, a, nil
}

// Call only with enrolledFolderControl and a registered file-browser worker.
// This opens the original registration and pinned handles, not a mutable Store.
func (g *Gateway) openEnrolledFolderInputs(parent context.Context, p Principal) (*privateFileStorage, *enrolledFolderAccess, error) {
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

	bad := func() (*privateFileStorage, *enrolledFolderAccess, error) {
		return nil, nil, fileError("files_storage_unavailable")
	}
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
	// This is a condition of the configured location only. The mounted
	// volume and its enrollment binding have not been authenticated.
	if errors.Is(err, errOwnedFolderReadOnly) {
		return nil, nil, fileError("files_storage_read_only")
	}
	if err != nil {
		return bad()
	}
	pin, err := b.nativeMediaPin(directory)
	if err != nil {
		return bad()
	}
	native, err := openPrivateFileStoragePinned(mediaPath, pin)
	if err != nil {
		return bad()
	}
	ok = true
	return native, a, nil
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

// FolderObservation links successful listings only within this grant and
// registration. It is neither authorization nor a receipt for any write.
func (a *enrolledFolderAccess) FolderObservation() string {
	if a.session == "" || a.version == 0 || a.binding.Store == "" ||
		a.binding.Owner != a.OwnerID() || a.binding.Epoch != a.IdentityEpoch() {
		return ""
	}
	body, err := json.Marshal(struct {
		Registration ownedFolderRegistration
		Version      uint64
	}{a.binding, a.version})
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(a.session))
	mac.Write([]byte("happy-folder-observation-v1\x00"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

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
	return err == nil && (a.storage == nil || a.binding.LargeMediaProfile != ownedFolderLargeMediaV1 || a.storage.checkRoot() == nil)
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

// MountedFolderMediaReviewScope is internal custody evidence for a reviewed
// transfer across two native callbacks. It must never be serialized to clients
// or accepted from them.
type MountedFolderMediaReviewScope struct {
	Store, Session, Epoch    string
	IdentityVersion          uint64
	MountID, Inode           uint64
	DeviceMajor, DeviceMinor uint32
}

// MountedFolderMediaScope must be called while the caller owns the live
// WithEnrolledFolderMedia callback. The resulting evidence is observational;
// only the exact native transaction can authorize a subsequent write.
func (g *Gateway) MountedFolderMediaScope(access fb.Access) (MountedFolderMediaReviewScope, error) {
	var empty MountedFolderMediaReviewScope
	a, ok := access.(*enrolledFolderAccess)
	if !ok || a == nil || a.gateway != g || a.binding.LargeMediaProfile != ownedFolderLargeMediaV1 || a.storage == nil {
		return empty, fileError("files_forbidden")
	}
	if err := a.Check(); err != nil {
		return empty, err
	}
	scope, err := a.storage.mountedMediaReviewScope()
	if err != nil {
		return empty, err
	}
	if err = a.Check(); err != nil {
		return empty, err
	}
	scope.Store, scope.Session, scope.Epoch, scope.IdentityVersion = a.binding.Store, a.session, a.binding.Epoch, a.version
	return scope, nil
}

// PairedFolderMediaScope distinguishes an ordinary library (zero, nil) from
// unavailable mounted evidence. Even a root listing omits the media profile,
// so use the enrolled binding, never the caller's path or listing.
func (g *Gateway) PairedFolderMediaScope(access fb.Access) (MountedFolderMediaReviewScope, error) {
	var empty MountedFolderMediaReviewScope
	a, ok := access.(*enrolledFolderAccess)
	if !ok || a == nil || a.gateway != g || a.storage == nil {
		return empty, fileError("files_forbidden")
	}
	if a.binding.LargeMediaProfile == "" {
		return empty, a.Check()
	}
	return g.MountedFolderMediaScope(access)
}

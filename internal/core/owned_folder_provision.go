package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

const folderRegistrationPrefix = ".folders-enrollment-"

type LocalFolderEnrollmentPlan struct {
	ID           string    `json:"id"`
	Operation    string    `json:"operation"`
	Expires      time.Time `json:"expires"`
	MediaRoot    string    `json:"mediaRoot,omitempty"`
	MediaProfile string    `json:"mediaProfile,omitempty"`
}

// EnrollOwnedFolders is offline-only. OpenLocalIdentity holds the same state
// lock as the normal service. No server, handler or remote client can call
// this path, and the existing root/flat catalog are never rewritten.
func (c *LocalIdentity) EnrollOwnedFolders(ctx context.Context, ownerInput string, confirm func(LocalFolderEnrollmentPlan) bool) error {
	return c.enrollOwnedFolders(ctx, ownerInput, "", "", confirm)
}

// EnrollOwnedFoldersOnMount never changes an already enrolled library or
// migrates bytes. It only initializes a new library on an existing mount.
func (c *LocalIdentity) EnrollOwnedFoldersOnMount(ctx context.Context, ownerInput, mediaRoot string, confirm func(LocalFolderEnrollmentPlan) bool) error {
	if mediaRoot == "" {
		return fail("folders_media_mount_unavailable")
	}
	return c.enrollOwnedFolders(ctx, ownerInput, mediaRoot, "", confirm)
}

// EnrollOwnedFoldersWithMountedMedia creates only a new empty library on the
// explicitly reviewed independent mount. It never upgrades or migrates an
// existing registration, and there is no HTTP enrollment authority.
func (c *LocalIdentity) EnrollOwnedFoldersWithMountedMedia(ctx context.Context, ownerInput, mediaRoot string, confirm func(LocalFolderEnrollmentPlan) bool) error {
	return c.enrollOwnedFolders(ctx, ownerInput, mediaRoot, ownedFolderLargeMediaV1, confirm)
}

// EnrollOwnedFoldersWithMountedMediaReceipt performs a new enrollment only.
// The digest is not recoverable through this method from an existing library.
func (c *LocalIdentity) EnrollOwnedFoldersWithMountedMediaReceipt(ctx context.Context, ownerInput, mediaRoot string, confirm func(LocalFolderEnrollmentPlan) bool) (string, error) {
	var digest string
	if err := c.enrollOwnedFoldersOnce(ctx, ownerInput, mediaRoot, ownedFolderLargeMediaV1, confirm, &digest); err != nil {
		return "", err
	}
	return digest, nil
}

func (c *LocalIdentity) enrollOwnedFolders(ctx context.Context, ownerInput, mediaRoot, profile string, confirm func(LocalFolderEnrollmentPlan) bool) error {
	return c.enrollOwnedFoldersOnce(ctx, ownerInput, mediaRoot, profile, confirm, nil)
}

// enrollmentSite examines the mount and defines the check that every step
// of an enrollment repeats under the state lock.
func (c *LocalIdentity) enrollmentSite(mediaRoot, profile string) (os.FileInfo, func(*os.File) error, func() error, error) {
	var approvedMount os.FileInfo
	var pin func(*os.File) error
	if profile != "" {
		if profile != ownedFolderLargeMediaV1 || mediaRoot == "" {
			return nil, nil, nil, fail("folders_media_mount_unavailable")
		}
		var e error
		pin, e = ownedFolderNativeMediaPin(c.directory, mediaRoot)
		if e != nil {
			return nil, nil, nil, e
		}
	}
	if mediaRoot != "" {
		var e error
		approvedMount, e = checkMountedFolderRoot(c.directory, mediaRoot)
		if e != nil {
			return nil, nil, nil, e
		}
	}
	check := func() error {
		if e := c.checkLocked(); e != nil {
			return e
		}
		if c.pending != nil || string(c.marker) != identityMarker || c.g.state.Identity == nil || c.g.state.WriteBlocked {
			return fail("folders_enrollment_unavailable")
		}
		if !c.folderRegistrationStagesClear("") {
			return fail("folders_enrollment_existing_or_incomplete")
		}
		if approvedMount != nil {
			actual, e := checkMountedFolderRoot(c.directory, mediaRoot)
			if e != nil || !os.SameFile(approvedMount, actual) {
				return fail("folders_media_mount_unavailable")
			}
			// Never adopt an existing volume without its matching registration.
			if _, e := os.Lstat(filepath.Join(mediaRoot, privateFileRootName)); !os.IsNotExist(e) {
				return fail("folders_enrollment_existing_or_incomplete")
			}
		}
		for _, name := range []string{ownedFolderRegistrationName, ownedFolderRootName} {
			if _, e := c.root.Lstat(name); !os.IsNotExist(e) {
				return fail("folders_enrollment_existing_or_incomplete")
			}
		}
		return nil
	}
	return approvedMount, pin, check, nil
}

func (c *LocalIdentity) enrollOwnedFoldersOnce(ctx context.Context, ownerInput, mediaRoot, profile string, confirm func(LocalFolderEnrollmentPlan) bool, receipt *string) error {
	if c == nil || c.localIdentityData == nil || confirm == nil || ctx.Err() != nil {
		return fail("folders_enrollment_cancelled")
	}
	_, _, check, err := c.enrollmentSite(mediaRoot, profile)
	if err != nil {
		return err
	}
	c.g.mu.Lock()
	err = check()
	c.g.mu.Unlock()
	if err != nil {
		return err
	}
	raw, err := readLocalPrivateInput(ownerInput, 4096)
	if err != nil {
		return fail("folders_owner_input_unavailable")
	}
	keys := []string{"username", "password"}
	fields, parseErr := wolExactObject(raw, keys, keys)
	clear(raw)
	if parseErr != nil || len(fields) != 2 {
		return fail("folders_owner_input_invalid")
	}
	var username, password string
	nameErr := json.Unmarshal(fields["username"], &username)
	passErr := json.Unmarshal(fields["password"], &password)
	clear(fields["username"])
	clear(fields["password"])
	if nameErr != nil || passErr != nil || username == "" || password == "" {
		return fail("folders_owner_input_invalid")
	}
	p, err := c.g.AuthenticateIdentity(username, password, NewID())
	password = ""
	if err != nil || p.Role != "owner" || p.Scoped || p.IdentityEpoch == "" {
		return fail("folders_owner_required")
	}
	return c.enrollFoldersAs(ctx, p.Actor, p.IdentityEpoch, func() error { return c.g.fileInitializationAuthorityLocked(p) }, mediaRoot, profile, confirm, receipt)
}

// enrollFoldersAs creates and publishes the first folder library for an owner
// admitted elsewhere. Offline, the admission is the owner's verified password;
// at setup it is the owner this process has just created. admit runs under the
// state lock right before publication and fails once that admission is gone.
func (c *LocalIdentity) enrollFoldersAs(ctx context.Context, owner, epoch string, admit func() error, mediaRoot, profile string, confirm func(LocalFolderEnrollmentPlan) bool, receipt *string) error {
	if c == nil || c.localIdentityData == nil || confirm == nil || admit == nil || ctx.Err() != nil {
		return fail("folders_enrollment_cancelled")
	}
	g := c.g
	approvedMount, pin, check, err := c.enrollmentSite(mediaRoot, profile)
	if err != nil {
		return err
	}
	g.mu.Lock()
	err = check()
	g.mu.Unlock()
	if err != nil {
		return err
	}
	b := ownedFolderRegistration{FolderBinding: fb.FolderBinding{Store: "fs-" + NewID()[:32], Owner: owner, Epoch: epoch, LargeMediaProfile: profile}, MediaRoot: mediaRoot}
	seed, err := fb.InitialFolderMedia(b.FolderBinding)
	if err != nil {
		return fail("folders_enrollment_unavailable")
	}
	defer clear(seed)
	manifest, err := json.Marshal(b)
	if err != nil {
		return fail("folders_enrollment_unavailable")
	}
	defer clear(manifest)
	plan := LocalFolderEnrollmentPlan{ID: NewID(), Operation: "files.folders.enroll", Expires: minTime(g.now().Add(90*time.Second), c.expires), MediaRoot: mediaRoot, MediaProfile: profile}
	if ctx.Err() != nil || !confirm(plan) || ctx.Err() != nil {
		return fail("folders_enrollment_cancelled")
	}

	g.mu.Lock()
	err = check()
	if err == nil && (ctx.Err() != nil || !g.now().Before(plan.Expires) || admit() != nil) {
		err = fail("folders_enrollment_cancelled")
	}
	if err == nil {
		c.spent = true
	}
	if err == nil && (receipt != nil || retainRegistrationStage) {
		// Keep Close from releasing the state lease before the one-shot
		// publication and readback. No terminal or output under the mutex.
		defer g.mu.Unlock()
		if !c.folderRegistrationLeaseHeld() {
			return fail("local_custody_changed")
		}
		return c.publishNewFolderVolume(ctx, b, seed, manifest, approvedMount, pin, receipt)
	}
	g.mu.Unlock()
	if err != nil {
		return err
	}
	return c.publishNewFolderVolume(ctx, b, seed, manifest, approvedMount, pin, nil)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (c *LocalIdentity) publishNewFolderVolume(ctx context.Context, b ownedFolderRegistration, seed, manifest []byte, approvedMount os.FileInfo, pin func(*os.File) error, receipt *string) error {
	uncertain := func() error { return fail("folders_enrollment_incomplete") }
	if ctx.Err() != nil {
		return fail("folders_enrollment_cancelled")
	}
	var createErr error
	create := func() error {
		createErr = c.initializeFolderVolume(ctx, b, seed, approvedMount, pin)
		return createErr
	}
	if retainRegistrationStage {
		// Linux: stage the actual approved binding before touching the empty
		// library. The public registration must still follow media readback.
		if err := c.publishFolderRegistrationAfter(manifest, receipt, create); err != nil {
			if createErr != nil {
				return createErr
			}
			return uncertain()
		}
		return nil
	}
	if err := create(); err != nil {
		return err
	}
	if err := c.publishFolderRegistration(manifest, receipt); err != nil {
		return uncertain()
	}
	return nil
}

func (c *LocalIdentity) initializeFolderVolume(ctx context.Context, b ownedFolderRegistration, seed []byte, approvedMount os.FileInfo, pin func(*os.File) error) error {
	uncertain := func() error { return fail("folders_enrollment_incomplete") }
	if ctx.Err() != nil {
		return fail("folders_enrollment_cancelled")
	}
	if approvedMount == nil {
		if err := c.root.Mkdir(ownedFolderRootName, 0700); err != nil {
			return uncertain()
		}
		if err := c.syncDirectory(); err != nil {
			return uncertain()
		}
	} else {
		matched, e := checkMountedFolderRoot(c.directory, b.MediaRoot)
		if e != nil || !os.SameFile(approvedMount, matched) {
			return uncertain()
		}
	}
	p, err := b.mediaPath(c.directory)
	if err != nil {
		return uncertain()
	}
	media, err := createPrivateFileStoragePinned(p, approvedMount, pin)
	if err != nil {
		return uncertain()
	}
	r, err := media.Commit(fb.ImageIdentity{}, seed)
	ce := media.Close()
	if err != nil || ce != nil || !r.Durable || !r.MayHavePublished || ctx.Err() != nil {
		return uncertain()
	}
	reopened, err := openPrivateFileStoragePinned(p, pin)
	if err != nil {
		return uncertain()
	}
	im, err := reopened.Load()
	if err != nil || !bytes.Equal(im.Raw, seed) {
		_ = reopened.Close()
		return uncertain()
	}
	store, err := fb.OpenFolderMedia(reopened, b.FolderBinding)
	if err != nil {
		_ = reopened.Close()
		return uncertain()
	}
	if err := store.Close(); err != nil || ctx.Err() != nil {
		return uncertain()
	}
	if approvedMount != nil {
		matched, e := checkMountedFolderRoot(c.directory, b.MediaRoot)
		if e != nil || !os.SameFile(approvedMount, matched) {
			return uncertain()
		}
	}
	if pin != nil {
		// The freshly verified catalog was closed before publication. Keep
		// its original mount grant, not a fresh identity selected by path.
		parent, err := openLocalPrivateInputRoot(b.MediaRoot)
		if err != nil {
			return uncertain()
		}
		dir, err := siteOpen(parent, ".")
		if err == nil {
			err = pin(dir)
			if closeErr := dir.Close(); err == nil {
				err = closeErr
			}
		}
		if closeErr := parent.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return uncertain()
		}
	}
	return nil
}

func (c *LocalIdentity) folderRegistrationLeaseHeld() bool {
	dir, de := os.Lstat(c.directory)
	named, ne := c.root.Lstat("state.json.lock")
	held, he := c.g.lock.Stat()
	return de == nil && ne == nil && he == nil && os.SameFile(c.directoryInfo, dir) &&
		os.SameFile(held, named) && localPrivateFile(c.g.lock, held)
}

// Sync the private staging file before no-replace publication. A failed
// publication never authorizes a retry over an existing registration.
func (c *LocalIdentity) publishFolderRegistration(raw []byte, receipt *string) error {
	return c.publishFolderRegistrationAfter(raw, receipt, nil)
}

func (c *LocalIdentity) publishFolderRegistrationAfter(raw []byte, receipt *string, create func() error) error {
	tmp := folderRegistrationPrefix + NewID()
	f, err := c.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	published := false
	info, err := f.Stat()
	defer func() {
		if !published && info != nil {
			if staged, e := c.root.Lstat(tmp); e == nil && os.SameFile(info, staged) && singleLink(staged) {
				_ = c.root.Remove(tmp)
			}
		}
	}()
	if err != nil || !localPrivateFile(f, info) {
		return fail("local_file_unsafe")
	}
	n, err := f.Write(raw)
	if err != nil || n != len(raw) {
		return fail("local_file_unsafe")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	var retained *os.File
	if receipt != nil || retainRegistrationStage {
		retained, err = siteOpen(c.root, tmp)
		if err != nil {
			return err
		}
		defer retained.Close()
		if held, e := retained.Stat(); e != nil || !os.SameFile(info, held) || !localPrivateFile(retained, held) {
			return fail("local_file_unsafe")
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	if create != nil {
		checkStage := func() error {
			if retained == nil || !c.folderRegistrationLeaseHeld() || !c.folderRegistrationStagesClear(tmp) {
				return fail("local_custody_changed")
			}
			if _, e := c.root.Lstat(ownedFolderRegistrationName); !os.IsNotExist(e) {
				return fail("local_custody_changed")
			}
			held, he := retained.Stat()
			named, ne := c.root.Lstat(tmp)
			if he != nil || ne != nil || !os.SameFile(info, held) || !os.SameFile(held, named) ||
				!localPrivateFile(retained, held) || held.Size() != int64(len(raw)) {
				return fail("local_custody_changed")
			}
			staged := make([]byte, len(raw))
			defer clear(staged)
			if n, e := retained.ReadAt(staged, 0); e != nil || n != len(raw) || !bytes.Equal(staged, raw) {
				return fail("local_custody_changed")
			}
			return nil
		}
		if err = c.syncDirectory(); err != nil {
			return err
		}
		if err = c.checkpoint("folders.registration-staged"); err != nil {
			return err
		}
		if err = checkStage(); err != nil {
			return err
		}
		if err = create(); err != nil {
			return err
		}
		if err = checkStage(); err != nil {
			return err
		}
	}
	published, err = c.placeFolderRegistration(tmp, retained)
	if err != nil {
		return err
	}
	if err = c.syncDirectory(); err != nil {
		return err
	}
	if receipt != nil {
		if err := c.checkpoint("folders.registration-published"); err != nil {
			return err
		}
	}
	now, err := localRead(c.root, ownedFolderRegistrationName, 4096)
	defer clear(now)
	if err != nil || !bytes.Equal(now, raw) {
		return fail("local_file_unsafe")
	}
	if retained != nil {
		// Bind this answer to the exact inode created above, its original
		// bytes, and the still-held lock, not a later observation by path.
		committed := make([]byte, len(raw))
		defer clear(committed)
		if n, e := retained.ReadAt(committed, 0); e != nil || n != len(raw) || !bytes.Equal(committed, raw) {
			return fail("local_custody_changed")
		}
		observed, oe := retained.Stat()
		published, pe := c.root.Lstat(ownedFolderRegistrationName)
		if oe != nil || observed.Size() != int64(len(raw)) || !localPrivateFile(retained, observed) || pe != nil ||
			!os.SameFile(info, published) || !c.folderRegistrationLeaseHeld() {
			return fail("local_custody_changed")
		}
		if create != nil && !c.folderRegistrationStagesClear("") {
			return fail("local_custody_changed")
		}
		if receipt != nil {
			sum := sha256.Sum256(raw)
			*receipt = hex.EncodeToString(sum[:])
		}
	}
	return nil
}

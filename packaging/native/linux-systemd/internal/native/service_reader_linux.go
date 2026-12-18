//go:build linux

package native

import (
	"context"
	"errors"
	"os"
	"path"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Only public release/activation files and this service UID's own data are read.
// This type never constructs linuxHost/ownedCustody or opens the controller lock.
type linuxServiceReader struct {
	fs         *linuxFS
	renderUnit func(Release, Owner) ([]byte, error)
	product    bool
}

func NewServiceReader() (ServiceReader, error) {
	return newServiceReader(RenderUnit)
}

func NewBaiduManagedServiceReader() (ServiceReader, error) {
	return newServiceReader(renderBaiduManagedOptInUnit)
}

func newServiceReader(render func(Release, Owner) ([]byte, error)) (ServiceReader, error) {
	if os.Geteuid() == 0 || os.Getegid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return nil, errors.New("nonroot_service_required")
	}
	return &linuxServiceReader{fs: &linuxFS{paths: ProductionPaths(), owner: Owner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, anchors: map[string]ObjectIdentity{}}, renderUnit: render}, nil
}
func (s *linuxServiceReader) ReadActivation(ctx context.Context) (Activation, error) {
	var a Activation
	if e := ctx.Err(); e != nil {
		return a, e
	}
	b, e := readBounded(s.fs, ProductionPaths().Activation, 16<<10)
	if e != nil {
		return a, e
	}
	if e = validateRecord("activation.json", b); e != nil {
		return a, e
	}
	e = decodeClosed(b, 16<<10, &a)
	return a, e
}
func selfExecutable() (ObjectIdentity, string, error) {
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		return ObjectIdentity{}, "", e
	}
	defer f.Close()
	s, e := linuxIdentity(int(f.Fd()))
	if e != nil {
		return s, "", e
	}
	if s.Kind != "file" || s.UID != 0 || s.GID != 0 || s.Mode != 0755 || s.Links != 1 || s.Size > maxProgramBytes {
		return s, "", errors.New("self_executable_untrusted")
	}
	hash, e := hashFile(f, s.Size)
	if e != nil {
		return s, "", e
	}
	after, e := linuxIdentity(int(f.Fd()))
	if e != nil || s != after {
		return s, "", errors.New("self_executable_changed")
	}
	return s, hash, nil
}
func (s *linuxServiceReader) Self(ctx context.Context) (ServiceIdentity, error) {
	var out ServiceIdentity
	if e := ctx.Err(); e != nil {
		return out, e
	}
	out.EUID = uint32(os.Geteuid())
	out.EGID = uint32(os.Getegid())
	groups, e := os.Getgroups()
	if e != nil {
		return out, e
	}
	out.SupplementaryGroups = []uint32{}
	for _, g := range groups {
		out.SupplementaryGroups = append(out.SupplementaryGroups, uint32(g))
	}
	out.BootID, e = bootID()
	if e != nil {
		return out, e
	}
	id, hash, e := selfExecutable()
	if e != nil {
		return out, e
	}
	out.Executable = ProcessTuple{ExeInode: id.Inode, ExeSHA256: hash}
	return out, nil
}
func (s *linuxServiceReader) VerifySelected(ctx context.Context, a Activation) (Release, error) {
	var zero Release
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	if a.UID != uint32(os.Geteuid()) || a.GID != uint32(os.Getegid()) || !validID(a.ReleaseID) || !hashPattern.MatchString(a.BinarySHA256) {
		return zero, errors.New("selected_identity_invalid")
	}
	dir := path.Join(ProductionPaths().Releases, a.ReleaseID+"-"+a.BinarySHA256[:16])
	b, e := readBounded(s.fs, path.Join(dir, "manifest.json"), maxManifestBytes)
	if e != nil {
		return zero, e
	}
	if digest(b) != a.ManifestSHA256 {
		return zero, errors.New("selected_manifest_digest")
	}
	m, e := parseManifest(b)
	if e != nil {
		return zero, e
	}
	if m.Arch != runtime.GOARCH {
		return zero, errors.New("selected_arch_mismatch")
	}
	r := manifestRelease(m, digest(b), dir)
	if r.ID != a.ReleaseID || r.BinarySHA256 != a.BinarySHA256 || r.HelperSHA256 != a.HelperSHA256 {
		return zero, errors.New("selected_release_mismatch")
	}
	f, product, e := verifyProgram(s.fs, r, "happy")
	if e != nil {
		return zero, e
	}
	f.Close()
	helper, id, e := verifyProgram(s.fs, r, "happy-native")
	if e != nil {
		return zero, e
	}
	helper.Close()
	wantSHA := a.HelperSHA256
	if s.product {
		id, wantSHA = product, a.BinarySHA256
	}
	own, hash, e := selfExecutable()
	if e != nil || !sameObject(own, id) || hash != wantSHA {
		return zero, errors.New("selected_executable_not_self")
	}
	unit, e := readBounded(s.fs, ProductionPaths().Unit, 64<<10)
	if e != nil {
		return zero, e
	}
	expected, e := s.renderUnit(r, Owner{UID: a.UID, GID: a.GID})
	if e != nil {
		return zero, e
	}
	if digest(unit) != a.UnitSHA256 || string(unit) != string(expected) {
		return zero, errors.New("selected_unit_binding")
	}
	// Descriptor ownership, ACL, ancestry and existing data directory are checked
	// without creating a state lock or reading any root-private record.
	if _, e = s.fs.Stat(ProductionPaths().Data); e != nil {
		return zero, e
	}
	return r, nil
}

// The controller releases its exclusive state lease before requesting
// ManagerStart. For ABI 2, ExecStartPre shares the existing product lock only
// while inspecting. The product acquires its own exclusive lock on ExecStart.
func (s *linuxServiceReader) InspectOwnData(ctx context.Context, r Release) (result Inspection, err error) {
	if os.Geteuid() == 0 || uint32(os.Geteuid()) != s.fs.owner.UID || uint32(os.Getegid()) != s.fs.owner.GID {
		return Inspection{}, errors.New("service_identity_changed")
	}
	f, _, e := verifyProgram(s.fs, r, "happy")
	if e != nil {
		return Inspection{}, e
	}
	defer f.Close()
	if r.Manifest.AdapterABI == 2 {
		dir := ProductionPaths().Data
		root, e := s.fs.Stat(dir)
		if e != nil {
			return Inspection{}, e
		}
		lock, id, e := s.fs.Open(path.Join(dir, "state.json.lock"))
		if e != nil {
			return Inspection{}, e
		}
		defer func() {
			if closeErr := lock.Close(); closeErr != nil {
				result = Inspection{}
				err = errors.Join(err, closeErr)
			}
		}()
		if e = acquireRestartReadLease(lock, s.fs.owner, root, id); e != nil {
			return Inspection{}, e
		}
		if e = verifyRestartReadLease(s.fs.Stat, dir, root, id); e != nil {
			return Inspection{}, e
		}
		defer func() {
			if changed := verifyRestartReadLease(s.fs.Stat, dir, root, id); changed != nil {
				result = Inspection{}
				err = errors.Join(err, changed)
			}
		}()
	}
	raw, e := runDescriptor(ctx, f, path.Join(r.Directory, "happy"), inspectionArgumentsForRelease(r), nil, 16<<10, 15*time.Second)
	if e != nil {
		return Inspection{}, e
	}
	return parseReleaseInspection(r, raw)
}

func acquireRestartReadLease(lock *os.File, owner Owner, root, id ObjectIdentity) error {
	if e := validateObject(root, owner.UID, owner.GID, 0700, "directory", root.Device, false); e != nil {
		return e
	}
	if e := validateExistingLock(id, owner, root.Device); e != nil {
		return e
	}
	fd := int(lock.Fd())
	if e := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); e != nil {
		return e
	}
	if current, e := linuxIdentity(fd); e != nil || current != id {
		return errors.New("restart_lock_changed")
	}
	return nil
}

func verifyRestartReadLease(stat func(string) (ObjectIdentity, error), dir string, root, id ObjectIdentity) error {
	if current, e := stat(path.Join(dir, "state.json.lock")); e != nil || current != id {
		return errors.New("restart_lock_changed")
	}
	if current, e := stat(dir); e != nil || current != root {
		return errors.New("restart_directory_changed")
	}
	return nil
}

var _ ServiceReader = (*linuxServiceReader)(nil)

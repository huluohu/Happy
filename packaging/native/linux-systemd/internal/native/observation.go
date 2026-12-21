package native

import (
	"errors"
	"os"
	"path"
)

// This type deliberately has no Close, lock, WriteRecord or filesystem mutation
// method. It is a point-in-time view; callers must compare observations again.
type ownedReader struct {
	fs        fsAccess
	paths     Paths
	owner     Owner
	ownership OwnershipRecord
}

func (v *ownedReader) ReadRecord(name string) ([]byte, error) {
	if e := v.fs.Check(); e != nil {
		return nil, e
	}
	limit, _, e := recordSpec(name)
	if e != nil {
		return nil, e
	}
	target := path.Join(v.paths.Control, name)
	if name == "activation.json" {
		target = v.paths.Activation
	}
	raw, e := readBounded(v.fs, target, limit)
	if e != nil {
		return nil, e
	}
	if e = validateRecord(name, raw); e != nil {
		return nil, e
	}
	return raw, nil
}
func (v *ownedReader) ReadUnit() ([]byte, error) {
	if e := v.fs.Check(); e != nil {
		return nil, e
	}
	return readBounded(v.fs, v.paths.Unit, 64<<10)
}
func (v *ownedReader) VerifyRelease(r ReleaseIdentity) (Release, error) {
	if e := v.fs.Check(); e != nil {
		return Release{}, e
	}
	c := ownedCustody{fs: v.fs, paths: v.paths, owner: v.owner}
	return c.verifyReleaseIdentity(r)
}

var errOwnedDataReplaced = errors.New("owned_resource_replaced")

func readOwnedFS(fs fsAccess, p Paths, o Owner) (*ownedReader, error) {
	if p != ProductionPaths() {
		return nil, errors.New("fixed_paths_required")
	}
	raw, e := readBounded(fs, path.Join(p.Control, "ownership.json"), ownershipLimit)
	if e != nil {
		return nil, e
	}
	if e = validateRecord("ownership.json", raw); e != nil {
		return nil, e
	}
	var own OwnershipRecord
	if e = decodeClosed(raw, ownershipLimit, &own); e != nil {
		return nil, e
	}
	if own.Paths != p || own.Owner != o {
		return nil, errors.New("ownership_identity_mismatch")
	}
	resources := initialResources(p, o)
	if len(own.Resources) == 0 || len(own.Resources) > len(resources)+1 {
		return nil, errors.New("ownership_incomplete")
	}
	if own.Resources[0].Path != p.Control || !own.Resources[0].Observed {
		return nil, errors.New("original_control_identity_required")
	}
	for i, claim := range own.Resources {
		if i > 0 && claim.Path != resources[i-1].name {
			return nil, errors.New("ownership_resource_order_invalid")
		}
		actual, e := fs.Stat(claim.Path)
		if claim.Observed {
			if e != nil || !sameObject(actual, claim.Identity) {
				if claim.Path == p.Data {
					return nil, errOwnedDataReplaced
				}
				return nil, errors.New("owned_resource_replaced")
			}
			mode, uid, gid, kind := uint32(0700), uint32(0), uint32(0), "directory"
			if i > 0 {
				resource := resources[i-1]
				mode = resource.mode
				uid = resource.owner.UID
				gid = resource.owner.GID
				if !resource.directory {
					kind = "file"
				}
			}
			if e = validateObject(actual, uid, gid, mode, kind, actual.Device, false); e != nil {
				return nil, e
			}
			fs.Anchor(claim.Path, actual)
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("unobserved_existing_resource_refused")
		}
	}
	for i := len(own.Resources) - 1; i < len(resources); i++ {
		if _, e := fs.Stat(resources[i].name); !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("unowned_initial_resource")
		}
	}
	return &ownedReader{fs: fs, paths: p, owner: o, ownership: own}, nil
}

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

// DSMRelocationInput must be re-observed by a trusted native adapter using
// check-staged-media-v2, not bound from HTTP, a backup or a caller's claims.
// Receipt and Registration are independent pins. The callback reads the
// original receipt, never private account state, into this bounded input.
type DSMRelocationInput struct {
	// Internal only. Ownership passes to one observation, never to the UI.
	staged                *os.File
	stagedPath            string
	ReceiptJSON           []byte
	Receipt, Registration [32]byte
	Store                 string
	Target                DSMRelocationTarget
}

// Match backup-pair.py's canonical sorted JSON including its terminal LF.
type relocationMember struct {
	Mode   int    `json:"mode"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type relocationReceipt struct {
	Archives struct {
		App   string `json:"app"`
		Media string `json:"media"`
	} `json:"archives"`
	Binary  string `json:"binary"`
	Format  string `json:"format"`
	Members struct {
		App   map[string]relocationMember `json:"app"`
		Media map[string]relocationMember `json:"media"`
	} `json:"members"`
	Observation  string `json:"observation"`
	Registration string `json:"registration"`
}

func (input DSMRelocationInput) checkedReceipt() (relocationReceipt, bool) {
	var v relocationReceipt
	target := input.Target
	raw := input.ReceiptJSON
	if target.Installation == ([32]byte{}) || target.Directory == ([32]byte{}) || target.Device == 0 || target.Inode == 0 || target.MountID == 0 ||
		len(raw) == 0 || len(raw) > 24<<10 || sha256.Sum256(raw) != input.Receipt || json.Unmarshal(raw, &v) != nil ||
		v.Format != "happy-dsm-stopped-pair-v2" || v.Registration != hex.EncodeToString(input.Registration[:]) ||
		!frontendHex(v.Binary, 32) || !frontendHex(v.Observation, 32) || !frontendHex(v.Archives.App, 32) || !frontendHex(v.Archives.Media, 32) {
		return v, false
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return v, false
	}
	limits := map[string]int64{"state.json": 8 << 20, "state.json.identity-required": 128, ownedFolderRegistrationName: 4096, "password-policy.json": 2 << 20, "management-tls.json": 2 << 20, "management-ca.pem": 1 << 20}
	if len(v.Members.App) != len(limits) || len(v.Members.Media) < 1 || len(v.Members.Media) > 65 {
		return v, false
	}
	for name, limit := range limits {
		m := v.Members.App[name]
		if m.Mode != 0600 || m.Size < 1 || m.Size > limit || !frontendHex(m.SHA256, 32) {
			return v, false
		}
	}
	marker := sha256.Sum256([]byte(identityMarker))
	if v.Members.App["state.json.identity-required"] != (relocationMember{0600, hex.EncodeToString(marker[:]), int64(len(identityMarker))}) ||
		v.Members.App[ownedFolderRegistrationName].SHA256 != v.Registration {
		return v, false
	}
	var total int64
	for name, m := range v.Members.Media {
		if m.Mode != 0600 || !frontendHex(m.SHA256, 32) || m.Size < 0 {
			return v, false
		}
		if name == "index.json" {
			if m.Size == 0 || m.Size > 2<<20 {
				return v, false
			}
		} else {
			if !privateFileBlobID(fb.BlobID(name)) || m.Size > fb.MaxMountedFolderMediaBytes {
				return v, false
			}
			total += m.Size
		}
	}
	return v, v.Members.Media["index.json"].Size > 0 && total <= 124<<20
}

func (g *Gateway) relocationOwner(p Principal) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := p.authority
	now := g.now()
	return a != nil && a.source == authoritySourceLocalPassword && a.issued && !now.Before(a.created) && now.Before(a.created.Add(5*time.Minute)) && g.fileInitializationAuthorityLocked(p) == nil
}

// ReviewDSMRelocation performs a single synchronous owner review, not a
// transfer grant. Nil means only that the owner reviewed unchanged evidence.
// There is no signature, disk change, listener, activation or replay API.
// A future durable issuer must independently admit its own transaction.
func (g *Gateway) ReviewDSMRelocation(ctx context.Context, p Principal, preflight func(context.Context) (DSMRelocationInput, error), prompt func(DSMRelocationReview) string) error {
	bad := fileError("files_forbidden")
	if g == nil || ctx == nil || preflight == nil || prompt == nil {
		return bad
	}
	observe := func() (relocationSnapshot, bool) {
		var out relocationSnapshot
		if ctx.Err() != nil || !g.relocationOwner(p) {
			return out, false
		}
		in, err := preflight(ctx)
		if in.staged != nil {
			defer in.staged.Close()
		}
		if err != nil || ctx.Err() != nil || len(in.Store) != 35 || !g.relocationOwner(p) {
			return out, false
		}
		rec, ok := in.checkedReceipt()
		if !ok {
			return out, false
		}
		err = g.inspectEnrolledFolderInput(ctx, p, in.Store, func(storage fb.ReadStorage, a fb.Access, b ownedFolderRegistration, _ os.FileInfo) error {
			scope, e := g.MountedFolderMediaScope(a)
			if e != nil || scope.Store != in.Store || b.Owner != p.Actor || b.Epoch != p.IdentityEpoch ||
				sha256.Sum256([]byte(b.MediaRoot)) == in.Target.Directory {
				return bad
			}
			raw, e := json.Marshal(b)
			if e != nil || sha256.Sum256(raw) != in.Registration || int64(len(raw)) != rec.Members.App[ownedFolderRegistrationName].Size {
				return bad
			}
			review := DSMRelocationReview{Receipt: in.Receipt, Registration: in.Registration, Store: in.Store, Target: in.Target}
			inspection, valid := storage.(*privateFileInspection)
			if !valid || inspection.storage == nil {
				return bad
			}
			rootInode, stageMount, distinct := dsmCompareRoots(inspection.storage.dir, b.MediaRoot, scope, in, func() bool {
				return matchRelocationContent(storage, a, b, rec.Members.Media, &review)
			})
			if !distinct {
				return bad
			}
			again, e := g.MountedFolderMediaScope(a)
			if e != nil || again != scope {
				return bad
			}
			out = relocationSnapshot{rootInode: rootInode, stageMount: stageMount, review: review, authority: scope.Session, identity: scope.IdentityVersion, mount: scope.MountID, inode: scope.Inode, major: scope.DeviceMajor, minor: scope.DeviceMinor}
			return nil
		})
		return out, err == nil && ctx.Err() == nil && g.relocationOwner(p)
	}
	if !reviewRelocation(g.now, observe, prompt, NewID()) {
		return bad
	}
	return nil
}

func matchRelocationContent(s fb.ReadStorage, a fb.Access, b ownedFolderRegistration, members map[string]relocationMember, r *DSMRelocationReview) bool {
	image, err := s.Load()
	defer clear(image.Raw)
	if err != nil || !image.Identity.Present {
		return false
	}
	r.Index = sha256.Sum256(image.Raw)
	if r.Index != image.Identity.SHA256 || members["index.json"] != (relocationMember{0600, hex.EncodeToString(r.Index[:]), int64(len(image.Raw))}) {
		return false
	}
	blobs, err := fb.ColdMountedMediaCatalog(image.Raw, b.FolderBinding)
	if err != nil || len(blobs)+1 != len(members) {
		return false
	}
	for _, row := range blobs {
		if members[string(row.ID)] != (relocationMember{0600, row.SHA256, row.Bytes}) || a.Check() != nil {
			return false
		}
		file, e := s.OpenBlob(row.ID)
		if e != nil {
			return false
		}
		digest := sha256.New()
		n, readErr := io.Copy(digest, io.LimitReader(file, row.Bytes+1))
		verifyErr := file.Verify()
		closeErr := file.Close()
		if readErr != nil || verifyErr != nil || closeErr != nil || n != row.Bytes || hex.EncodeToString(digest.Sum(nil)) != row.SHA256 {
			return false
		}
		r.Bytes += n
		r.Files++
	}
	inv, err := s.Scan()
	if err != nil || !matchUpgradeMediaInventory(blobs, inv, int64(len(image.Raw))) {
		return false
	}
	final, err := s.Load()
	defer clear(final.Raw)
	return err == nil && final.Identity == image.Identity && bytes.Equal(final.Raw, image.Raw) && a.Check() == nil
}

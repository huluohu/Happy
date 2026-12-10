package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	fb "happy.local/happy/internal/filebrowser"
)

const baiduPairPresetFile = "baidu-pair-preset-v1.json"
const reference115PairPresetFile = "owned-115-pair-preset-v1.json"
const alipanPairPresetFile = "owned-alipan-pair-preset-v1.json"

// PairPresetKind selects a fixed private file and on-disk schema discriminator.
type PairPresetKind uint8

const (
	PairPresetBaidu PairPresetKind = iota
	PairPresetReference115
	PairPresetAlipan
)

func (k PairPresetKind) file() (string, string) {
	switch k {
	case PairPresetBaidu:
		return baiduPairPresetFile, ""
	case PairPresetReference115:
		return reference115PairPresetFile, "owned-115"
	case PairPresetAlipan:
		return alipanPairPresetFile, "owned-alipan"
	default:
		return "", ""
	}
}

var reference115PresetFolder = regexp.MustCompile(`^[A-Za-z0-9_-]{1,192}$`)

var baiduPresetHash = regexp.MustCompile("^[a-f0-9]{64}$")

type BaiduPairPreset struct {
	ID     string          `json:"id"`
	Remote string          `json:"remote"`
	Local  fb.FolderRecord `json:"local"`
}
type baiduPairPresetRecord struct {
	View     BaiduPairPreset `json:"preset"`
	Owner    string          `json:"owner"`
	Epoch    string          `json:"epoch"`
	Store    string          `json:"store"`
	Binding  string          `json:"binding"`
	Provider string          `json:"provider,omitempty"`
}
type BaiduPresetChange struct {
	Action, Expected, Remote, Binding, Folder string
	Revision, Version, Generation             uint64
}

// BaiduPairPreset is local-only. It never starts a job or reads a provider.
func (g *Gateway) BaiduPairPreset(ctx context.Context, p Principal, change BaiduPresetChange) (out *BaiduPairPreset, err error) {
	return g.StoragePairPreset(ctx, p, PairPresetBaidu, change)
}

// StoragePairPreset handles only the fixed local metadata for a known provider.
func (g *Gateway) StoragePairPreset(ctx context.Context, p Principal, kind PairPresetKind, change BaiduPresetChange) (out *BaiduPairPreset, err error) {
	file, provider := kind.file()
	bad := func() error { return fail("baidu_preset_unavailable") }
	if file == "" {
		return nil, bad()
	}
	if change.Action == "read" {
		return g.readStoragePreset(ctx, p, file, provider)
	}
	err = g.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
		access, ok := a.(*enrolledFolderAccess)
		if !ok || access.binding.Store == "" {
			return bad()
		}
		root, e := openLocalPrivateInputRoot(filepath.Dir(g.path))
		if e != nil {
			return bad()
		}
		defer root.Close()
		current, e := loadStoragePreset(root, file, provider, a.OwnerID(), a.IdentityEpoch(), access.binding.Store)
		if e != nil {
			return e
		}
		switch change.Action {
		case "verify":
			if current.View.ID == "" {
				return nil
			}
			if current.View.ID != change.Expected || current.View.Remote != change.Remote || current.View.Local.ID != change.Folder || current.Binding != change.Binding {
				return bad()
			}
			f, e := v.List(a, current.View.Local.ID)
			if e != nil || f.Current.Name != current.View.Local.Name || f.Current.Parent != current.View.Local.Parent ||
				f.Current.Revision != change.Revision || f.Version != change.Version || f.Generation != change.Generation {
				return bad()
			}
			out = &current.View
			return nil
		case "save", "forget":
			if current.View.ID != change.Expected {
				return bad()
			}
			if change.Action == "forget" {
				if current.View.ID == "" {
					return nil
				}
				if a.Check() != nil || root.Remove(file) != nil {
					return bad()
				}
				return syncBaiduPresetRoot(root)
			}
			// Editing a Baidu preset only changes the local side. A different
			// account or remote directory requires an intentional forget and
			// a new saved pair, rather than inheriting the existing preset.
			if kind == PairPresetBaidu && current.View.ID != "" &&
				(current.View.Remote != change.Remote || current.Binding != change.Binding) {
				return bad()
			}
			if (kind == PairPresetBaidu && (!strings.HasPrefix(change.Remote, "/") || len(change.Remote) > 512)) ||
				(kind == PairPresetReference115 && !reference115PresetFolder.MatchString(change.Remote)) ||
				(kind == PairPresetAlipan && (change.Remote == "" || len(change.Remote) > 1024 || strings.ContainsAny(change.Remote, "\r\n\x00"))) || !baiduPresetHash.MatchString(change.Binding) {
				return bad()
			}
			f, e := v.List(a, change.Folder)
			if e != nil || f.Current.ID != change.Folder || f.Current.Revision != change.Revision || f.Version != change.Version || f.Generation != change.Generation {
				return bad()
			}
			next := baiduPairPresetRecord{BaiduPairPreset{NewID(), change.Remote, f.Current}, a.OwnerID(), a.IdentityEpoch(), access.binding.Store, change.Binding, provider}
			wire, e := json.Marshal(next)
			if e != nil || len(wire) > 4096 || a.Check() != nil {
				return bad()
			}
			if e = writeStoragePreset(root, file, wire); e != nil {
				return bad()
			}
			out = &next.View
			return nil
		default:
			return bad()
		}
	})
	return
}

func loadStoragePreset(root *os.Root, file, provider, owner, epoch, store string) (out baiduPairPresetRecord, err error) {
	bad := func() error { return fail("baidu_preset_unavailable") }
	raw, e := localRead(root, file, 4096)
	if e != nil {
		return out, bad()
	}
	defer clear(raw)
	if raw == nil {
		return out, nil
	}
	var saved baiduPairPresetRecord
	if json.Unmarshal(raw, &saved) != nil {
		return out, bad()
	}
	canonical, e := json.Marshal(saved)
	if e != nil || !bytes.Equal(canonical, raw) || saved.Provider != provider || saved.View.ID == "" || saved.View.Local.ID == "" ||
		!baiduPresetHash.MatchString(saved.Binding) || saved.Owner == "" || saved.Epoch == "" || saved.Store == "" {
		return out, bad()
	}
	if saved.Owner != owner || saved.Epoch != epoch || saved.Store != store {
		return out, nil
	}
	return saved, nil
}

func (g *Gateway) readStoragePreset(ctx context.Context, p Principal, file, provider string) (*BaiduPairPreset, error) {
	saved, err := g.readStoragePresetRecord(ctx, p, file, provider)
	if err != nil || saved.View.ID == "" {
		return nil, err
	}
	return &saved.View, nil
}

// BaiduRecoveryBinding is private to the server. It exposes neither the
// provider identity nor its stored hash to clients.
type BaiduRecoveryBinding struct {
	id, remote, hash string
}

func (b BaiduRecoveryBinding) Pinned() bool { return b.id != "" }

// MatchesPresetID checks the opaque saved-pair identity without exposing it.
func (b BaiduRecoveryBinding) MatchesPresetID(id string) bool { return b.Pinned() && b.id == id }

func (b BaiduRecoveryBinding) Matches(remote, hash string) bool {
	return b.Pinned() && b.remote == remote && b.hash == hash
}

func (g *Gateway) BaiduRecoveryBinding(ctx context.Context, p Principal) (BaiduRecoveryBinding, error) {
	saved, err := g.readStoragePresetRecord(ctx, p, baiduPairPresetFile, "")
	return BaiduRecoveryBinding{saved.View.ID, saved.View.Remote, saved.Binding}, err
}

func (g *Gateway) readStoragePresetRecord(ctx context.Context, p Principal, file, provider string) (baiduPairPresetRecord, error) {
	bad := func() error { return fail("baidu_preset_unavailable") }
	// A read merely describes the frozen preference. Use the private enrollment
	// manifest, not the file-volume write lock or a retained provider session.
	g.mu.Lock()
	denied := ctx.Err() != nil || g.fileInitializationAuthorityLocked(p) != nil || p.authority == nil || !p.authority.issued
	dir := filepath.Dir(g.path)
	g.mu.Unlock()
	if denied {
		return baiduPairPresetRecord{}, bad()
	}
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return baiduPairPresetRecord{}, bad()
	}
	defer root.Close()
	raw, e := localRead(root, ownedFolderRegistrationName, 4096)
	if e != nil {
		return baiduPairPresetRecord{}, bad()
	}
	defer clear(raw)
	if raw == nil {
		return baiduPairPresetRecord{}, nil
	}
	b, valid := decodeOwnedFolderRegistration(raw)
	if !valid || b.Owner != p.Actor || b.Epoch != p.IdentityEpoch {
		return baiduPairPresetRecord{}, bad()
	}
	saved, e := loadStoragePreset(root, file, provider, b.Owner, b.Epoch, b.Store)
	if e != nil || saved.View.ID == "" {
		return baiduPairPresetRecord{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if ctx.Err() != nil || g.fileInitializationAuthorityLocked(p) != nil {
		return baiduPairPresetRecord{}, bad()
	}
	return saved, nil
}

func syncBaiduPresetRoot(root *os.Root) error {
	d, e := root.Open(".")
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func writeStoragePreset(root *os.Root, file string, wire []byte) error {
	name := ".pair-preset-" + NewID()
	f, e := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer root.Remove(name)
	defer f.Close()
	if _, e = f.Write(wire); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = root.Rename(name, file); e != nil {
		return e
	}
	return syncBaiduPresetRoot(root)
}

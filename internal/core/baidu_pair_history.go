package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"

	fb "happy.local/happy/internal/filebrowser"
)

// The application root and the enrolled files root are independent. A
// replacement library can carry identical registration, index and payloads.
func baiduPairDirectoryIdentity(info os.FileInfo) ([2]uint64, bool) {
	if info == nil || !info.IsDir() {
		return [2]uint64{}, false
	}
	dev, ok := privateFileDevice(info)
	st := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if !ok || st.Kind() != reflect.Struct {
		return [2]uint64{}, false
	}
	ino := st.FieldByName("Ino")
	if !ino.IsValid() || !ino.CanUint() || ino.Uint() == 0 {
		return [2]uint64{}, false
	}
	return [2]uint64{dev, ino.Uint()}, true
}

// BaiduPairFileOrigin is only a comparison commitment for a specific saved
// pair and unchanged library item. No credential or path is disclosed.
func (g *Gateway) BaiduPairFileOrigin(ctx context.Context, p Principal, preset, remote, account, name, sum string, size int) ([32]byte, error) {
	bad := func() ([32]byte, error) { return [32]byte{}, fail("baidu_preset_unavailable") }
	saved, err := g.readStoragePresetRecord(ctx, p, baiduPairPresetFile, "")
	if err != nil || preset == "" || saved.View.ID != preset || saved.View.Remote != remote ||
		saved.Owner != p.Actor || saved.Epoch != p.IdentityEpoch || saved.Binding != account || size <= 0 {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if err != nil {
		return bad()
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return bad()
	}
	app, ok := baiduPairDirectoryIdentity(info)
	if !ok {
		return bad()
	}
	reg, err := localRead(root, ownedFolderRegistrationName, 4096)
	defer clear(reg)
	if err != nil || reg == nil {
		return bad()
	}
	binding, valid := decodeOwnedFolderRegistration(reg)
	if !valid || binding.Store != saved.Store || binding.Owner != p.Actor || binding.Epoch != p.IdentityEpoch {
		return bad()
	}
	var result [32]byte
	err = g.inspectEnrolledFolderInput(ctx, p, saved.Store, func(v fb.ReadStorage, a fb.Access, original ownedFolderRegistration, mediaInfo os.FileInfo) error {
		media, ok := baiduPairDirectoryIdentity(mediaInfo)
		if !ok {
			return fail("baidu_preset_unavailable")
		}
		actual, err := json.Marshal(original)
		if err != nil || sha256.Sum256(actual) != sha256.Sum256(reg) {
			return fail("baidu_preset_unavailable")
		}
		scope, err := g.PairedFolderMediaScope(a)
		if err != nil {
			return err
		}
		f, err := fb.InspectEnrolledFileOrigin(ctx, v, original.FolderBinding, a,
			fb.FolderRecord{ID: saved.View.Local.ID, Parent: saved.View.Local.Parent, Name: saved.View.Local.Name},
			name, sum, int64(size))
		if err != nil || f.Current.ID != saved.View.Local.ID || f.Current.Name != saved.View.Local.Name || f.Current.Parent != saved.View.Local.Parent {
			return fail("baidu_preset_unavailable")
		}
		for _, item := range f.Items {
			if item.Name != name {
				continue
			}
			if result != [32]byte{} || item.ID == "" || item.Revision == 0 || item.Trashed || item.SHA256 != sum || item.Bytes != int64(size) {
				return fail("baidu_preset_unavailable")
			}
			wire, err := json.Marshal([]any{"happy:baidu:original-file:v2", saved, p.AuthVersion, app, media,
				sha256.Sum256(reg), scope.MountID, scope.Inode, scope.DeviceMajor, scope.DeviceMinor,
				item.ID, item.Revision, item.Name, item.Bytes, item.SHA256})
			if err != nil {
				return err
			}
			result = sha256.Sum256(wire)
			clear(wire)
		}
		return a.Check()
	})
	if err != nil || result == [32]byte{} || ctx.Err() != nil {
		return bad()
	}
	again, err := localRead(root, ownedFolderRegistrationName, 4096)
	defer clear(again)
	named, statErr := os.Lstat(filepath.Dir(g.path))
	if err != nil || statErr != nil || !os.SameFile(info, named) || sha256.Sum256(again) != sha256.Sum256(reg) {
		return bad()
	}
	return result, nil
}

// inspectEnrolledFolderInput keeps the same single-flight and owner lifetime as
// WithEnrolledFolderMedia but exposes neither a mutable store nor a writer.
func (g *Gateway) inspectEnrolledFolderInput(ctx context.Context, p Principal, store string, inspect func(fb.ReadStorage, fb.Access, ownedFolderRegistration, os.FileInfo) error) (err error) {
	if ctx.Err() != nil || inspect == nil || store == "" || !g.enrolledFolderControl.TryLock() {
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
	native, a, err := g.openEnrolledFolderInputs(ctx, p)
	if err != nil {
		return err
	}
	defer a.Close()
	defer func() {
		if e := native.Close(); e != nil && err == nil {
			err = fileError("files_storage_uncertain")
		}
	}()
	a.storage = native
	if a.binding.Store != store || a.Check() != nil || native.checkRoot() != nil {
		return fileError("files_storage_unavailable")
	}
	if err := inspect(&privateFileInspection{storage: native}, a, a.binding, native.info); err != nil {
		return err
	}
	if native.checkRoot() != nil || a.Check() != nil || ctx.Err() != nil {
		return fileError("files_storage_unavailable")
	}
	return nil
}

// BaiduScheduleLibrary is a comparison-only commitment. It survives an
// uncertain write without retaining the session, lease, or any file bytes.
type BaiduScheduleLibrary struct {
	store string
	pin   [32]byte
}

// BaiduScheduleScope supplements (never replaces) the native mount proof.
// Ordinary app libraries all have zero mount scope, even when independently
// enrolled. Catalog counters are mutable and cannot identify a registration.
func (g *Gateway) BaiduScheduleScope(access fb.Access) (MountedFolderMediaReviewScope, BaiduScheduleLibrary, error) {
	scope, err := g.PairedFolderMediaScope(access)
	if err != nil {
		return scope, BaiduScheduleLibrary{}, err
	}
	a := access.(*enrolledFolderAccess) // authenticated by PairedFolderMediaScope
	observation := a.FolderObservation()
	root, ok := baiduPairDirectoryIdentity(a.storage.info)
	if !ok || observation == "" {
		return scope, BaiduScheduleLibrary{}, fileError("files_storage_unavailable")
	}
	body, err := json.Marshal([]any{"happy:baidu:schedule-library:v1", observation, root, scope})
	if err != nil {
		return scope, BaiduScheduleLibrary{}, err
	}
	defer clear(body)
	return scope, BaiduScheduleLibrary{store: a.binding.Store, pin: sha256.Sum256(body)}, nil
}

// Use the read-only input factory: opening the mutable media store here
// could recover or cancel an unrelated unfinished local upload.
func (g *Gateway) CheckBaiduScheduleLibrary(ctx context.Context, p Principal, want BaiduScheduleLibrary) error {
	if want.store == "" {
		return fileError("files_storage_unavailable")
	}
	return g.inspectEnrolledFolderInput(ctx, p, want.store, func(_ fb.ReadStorage, a fb.Access, _ ownedFolderRegistration, _ os.FileInfo) error {
		_, now, err := g.BaiduScheduleScope(a)
		if err != nil || now != want {
			return fileError("files_storage_unavailable")
		}
		return nil
	})
}

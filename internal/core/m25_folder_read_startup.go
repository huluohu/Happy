package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

const folderReadStartupManifestName = "folders-read-only-manifest.json"

type folderReadStartupManifest struct {
	Schema   int                        `json:"schema"`
	Mode     string                     `json:"mode"`
	Binding  initialFolderGuardBinding  `json:"binding"`
	Main     [32]byte                   `json:"main"`
	Review   string                     `json:"reviewDigest"`
	Terminal folderTerminalReceiptProof `json:"terminal"`
}
type folderReadStartupLease struct {
	lifecycle   sync.RWMutex
	closed      bool
	root        *os.Root
	lock        *os.File
	manifestSHA [32]byte
	manifest    folderReadStartupManifest
}

func (x *folderReadStartupLease) Close() {
	x.lifecycle.Lock()
	defer x.lifecycle.Unlock()
	if x.closed {
		return
	}
	x.closed = true
	x.lock.Close()
	x.root.Close()
}

// Uncalled candidate-only selection boundary. A trusted caller must supply
// an independent approved manifest digest, not a digest read from this root.
// Never select using the current media's schema or any untrusted property.
// No normal Gateway, writable Store, recovery apply, or route is constructed.
func openFolderReadOnlyStartup(ctx context.Context, dir string, approved [32]byte) (*folderReadStartupLease, error) {
	refuse := func() (*folderReadStartupLease, error) { return nil, fail("files_storage_unavailable") }
	if approved == ([32]byte{}) || ctx.Err() != nil {
		return refuse()
	}
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return refuse()
	}
	lock, e := existingFolderReadLock(root)
	if e != nil {
		root.Close()
		return refuse()
	}
	x := &folderReadStartupLease{root: root, lock: lock, manifestSHA: approved}
	got, e := x.inspect(ctx)
	if e != nil {
		x.Close()
		return refuse()
	}
	x.manifest = got
	return x, nil
}
func (x *folderReadStartupLease) inspect(ctx context.Context) (folderReadStartupManifest, error) {
	refuse := func() (folderReadStartupManifest, error) {
		return folderReadStartupManifest{}, fail("files_storage_unavailable")
	}
	if ctx.Err() != nil {
		return refuse()
	}
	held := func() bool {
		actual, e := x.root.Stat(".")
		named, ne := os.Lstat(x.root.Name())
		info, ie := x.lock.Stat()
		lock, le := x.root.Lstat("state.json.lock")
		return e == nil && ne == nil && ie == nil && le == nil && os.SameFile(actual, named) && privateFileDirectory(named) &&
			os.SameFile(info, lock) && localPrivateFile(x.lock, info) && localCheckAncestry(x.root.Name(), false) == nil
	}
	if !held() {
		return refuse()
	}
	config, e := localRead(x.root, folderReadStartupManifestName, 8192)
	if e != nil || sha256.Sum256(config) != x.manifestSHA {
		return refuse()
	}
	var m folderReadStartupManifest
	if json.Unmarshal(config, &m) != nil || m.Schema != 1 || m.Mode != "fresh-v3-read-only" || m.Main == ([32]byte{}) ||
		!validWOLHex(m.Review, 64) || m.Terminal.Status != "succeeded" {
		return refuse()
	}
	exact, e := json.Marshal(m)
	if e != nil || !bytes.Equal(config, exact) {
		return refuse()
	}
	marker, e := localRead(x.root, "state.json.identity-required", 128)
	if e != nil || string(marker) != identityMarker {
		return refuse()
	}
	if _, e = x.root.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	before, be := x.root.Lstat("state.json")
	raw, e := localRead(x.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || be != nil || sha256.Sum256(raw) != m.Main {
		return refuse()
	}
	var terminal folderMainTerminalProof
	if json.Unmarshal(raw, &terminal) != nil || terminal.Receipt != m.Terminal {
		return refuse()
	}
	init, e := observeFolderMainPreparation(terminal.Prepare)
	stamp, se := time.Parse(folderCompletionStamp, terminal.Receipt.Finished)
	if e != nil || se != nil || !stamp.After(init.Job.AdmittedAt) || init.Consent == nil || init.Consent.ReviewDigest != m.Review || init.Plan.Binding != m.Binding {
		return refuse()
	}
	expected, e := json.Marshal(folderTerminalProofEnvelope(terminal.Prepare, init, stamp.Format(folderCompletionStamp)))
	defer clear(expected)
	if e != nil || !bytes.Equal(expected, raw) {
		return refuse()
	}
	path := filepath.Join(x.root.Name(), privateFileRootName)
	m0, e := os.Lstat(path)
	if e != nil {
		return refuse()
	}
	read, e := OpenPrivateFileInspection(path)
	if e != nil {
		return refuse()
	}
	b := m.Binding
	media, e := fb.InspectReadOnlyFreshFolderMedia(ctx, read, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	ce := read.Close()
	m1, me := os.Lstat(path)
	next, ne := localRead(x.root, "state.json", stateMaxBytes)
	defer clear(next)
	after, ae := x.root.Lstat("state.json")
	again, ge := localRead(x.root, folderReadStartupManifestName, 8192)
	newerMarker, nke := localRead(x.root, "state.json.identity-required", 128)
	if e != nil || ce != nil || me != nil || ne != nil || ae != nil || ge != nil || nke != nil || !media.Empty || media.Unresolved != 0 ||
		hex.EncodeToString(media.Fingerprint[:]) != m.Terminal.Fingerprint || !privateFileSame(m0, m1) || !privateFileSame(before, after) ||
		!bytes.Equal(raw, next) || !bytes.Equal(config, again) || !bytes.Equal(marker, newerMarker) || !held() || ctx.Err() != nil {
		return refuse()
	}
	if _, e = x.root.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	return m, nil
}

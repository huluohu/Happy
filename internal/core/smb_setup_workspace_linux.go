//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// A writable setup is an independent authority mode, never a V2/V3
// entitlement. Only a launcher-pinned ordinary Linux workspace can enter it.
const smbSavedWritableSchema = 4
const smbSetupWorkspaceMarker = ".happy-smb-workspace-id"

type smbSetupWorkspace struct {
	root        *os.File
	pin         func(*os.File) error
	fingerprint string
	marker      smbSetupMediaWitness
	refs        []string
	creds       []*smbSetupCredential
	writers     int
}

func (w *smbSetupWorkspace) Close() {
	if w == nil {
		return
	}
	if w.root != nil {
		w.root.Close()
	}
	for _, credential := range w.creds {
		credential.close()
	}
}

func openSMBSetupWorkspace(p *NativeSMBPersistentWorkspace, data string, source *os.File) (*smbSetupWorkspace, error) {
	bad := fail("smb_setup_custody_unavailable")
	if p == nil || p.Backend != "directory" || p.PrivateLANWritable {
		return nil, bad
	}
	w := &smbSetupWorkspace{}
	failOpen := func() (*smbSetupWorkspace, error) { w.Close(); return nil, bad }
	var err error
	w.pin, err = ownedFolderNativeMediaPin(data, p.Directory)
	if err != nil {
		return failOpen()
	}
	root, err := openLocalPrivateInputRoot(p.Directory)
	if err != nil {
		return failOpen()
	}
	w.root, err = siteOpen(root, ".")
	root.Close()
	if err != nil || w.pin(w.root) != nil {
		return failOpen()
	}
	got, err := w.root.Stat()
	src, se := source.Stat()
	if err != nil || se != nil {
		return failOpen()
	}
	st, ok := got.Sys().(*syscall.Stat_t)
	dev, good := privateFileDevice(src)
	if !ok || !good || dev == uint64(st.Dev) || !localDescriptorACL(w.root) {
		return failOpen()
	}
	// Bind a private, operator-provisioned identity from this actual mount,
	// not just a device number that could be reused after reboot. This marker
	// starts with a dot and is not a valid name in the SMB directory backend.
	if SMBDirectoryLookupKey("/"+smbSetupWorkspaceMarker) != "" {
		return failOpen()
	}
	raw, marker := w.markerBytes()
	if len(raw) != smbSetupAuthoritySize {
		clear(raw)
		return failOpen()
	}
	w.marker = smbSetupMediaWitness{sha256.Sum256(raw), marker}
	clear(raw)
	h := sha256.Sum256([]byte(fmt.Sprintf("happy-smb-workspace-v1:%x:%d", w.marker.pin, st.Ino)))
	w.fingerprint = hex.EncodeToString(h[:])
	w.refs = append([]string{p.WriterCredentialFile}, p.AdditionalWriterCredentialFiles...)
	w.writers = len(w.refs)
	w.refs = append(w.refs, p.ReaderCredentialFiles...)
	for _, path := range w.refs {
		q, err := openSMBSetupCredential(path)
		if err != nil {
			return failOpen()
		}
		w.creds = append(w.creds, q)
		i, err := q.file.Stat()
		if err != nil {
			return failOpen()
		}
		d, ok := privateFileDevice(i)
		if !ok || d == uint64(st.Dev) || d == dev {
			return failOpen()
		}
	}
	return w, nil
}

func (w *smbSetupWorkspace) markerBytes() ([]byte, os.FileInfo) {
	id, err := dlnaMountID(w.root)
	if err != nil || id == 0 {
		return nil, nil
	}
	d := heldSMBDirectory{context.Background(), w.root, id}
	info, err := d.stat(smbSetupWorkspaceMarker)
	if err != nil || !info.Mode().IsRegular() || info.Size() != smbSetupAuthoritySize {
		return nil, nil
	}
	raw, err := d.read(smbSetupWorkspaceMarker, smbSetupAuthoritySize, info)
	if err != nil {
		clear(raw)
		return nil, nil
	}
	return raw, info
}

func (w *smbSetupWorkspace) current() bool {
	if w == nil {
		return true
	}
	if w.pin(w.root) != nil {
		return false
	}
	raw, info := w.markerBytes()
	valid := len(raw) == smbSetupAuthoritySize && sha256.Sum256(raw) == w.marker.pin && privateFileSame(w.marker.info, info)
	clear(raw)
	if !valid {
		return false
	}
	for i, c := range w.creds {
		if !c.current(w.refs[i]) {
			return false
		}
	}
	return true
}

// Calls under custody.mu, with read-only and writable users disjoint.
func (c *nativeSMBSetupCustody) workspaceAccounts() ([]NativeSMBSavedAccount, []NativeSMBSavedAccount, error) {
	w := c.workspace
	if w == nil {
		return nil, nil, nil
	}
	bad := fail("smb_setup_custody_unavailable")
	source, err := c.heldAccounts()
	defer clear(source)
	if err != nil {
		return nil, nil, bad
	}
	seen := make(map[string]bool)
	for _, a := range source {
		seen[a.Username] = true
	}
	all := make([]NativeSMBSavedAccount, 0, len(w.creds))
	for _, file := range w.creds {
		u, p, err := file.heldValue()
		if err != nil || seen[u] {
			clear(all)
			return nil, nil, bad
		}
		seen[u] = true
		all = append(all, NativeSMBSavedAccount{u, p})
	}
	return all[:w.writers:w.writers], all[w.writers:], nil
}

func (c *nativeSMBSetupCustody) workspaceReview() (*NativeSMBWorkspaceReview, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workspace == nil {
		return nil, nil
	}
	if !c.currentLocked() {
		return nil, fail("smb_setup_custody_unavailable")
	}
	writers, readers, err := c.workspaceAccounts()
	defer clear(writers)
	defer clear(readers)
	if err != nil {
		return nil, err
	}
	x := &NativeSMBWorkspaceReview{Name: c.profile.PersistentWorkspace.Name, DirectoryID: c.workspace.fingerprint}
	for _, writer := range writers {
		x.Writers = append(x.Writers, writer.Username)
	}
	return x, nil
}

func (c *nativeSMBSetupCustody) heldWorkspace() (*NativeSMBSavedWorkspace, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workspace == nil || !c.currentLocked() {
		return nil, fail("smb_setup_custody_unavailable")
	}
	writers, readers, err := c.workspaceAccounts()
	if err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(c.workspace.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		clear(writers)
		clear(readers)
		return nil, err
	}
	return &NativeSMBSavedWorkspace{
		Name: c.profile.PersistentWorkspace.Name, Root: os.NewFile(uintptr(fd), filepath.Base(c.profile.PersistentWorkspace.Directory)),
		Writers: writers, Readers: readers,
	}, nil
}

type smbSavedOwner struct {
	Actor, Epoch string
	AuthVersion  uint64
	AppScope     string
}

func (o smbSavedOwner) owns(p Principal) bool {
	return p.Actor == o.Actor && p.IdentityEpoch == o.Epoch && p.AuthVersion == o.AuthVersion
}

// A copied application state/identity book cannot transfer a writable grant
// into a different application's private root, even with the same host input.
func (m *NativeSMBSetup) workspaceAppScope() (string, bool) {
	if m.app == nil {
		return "", false
	}
	info, err := m.app.Stat(".")
	if err != nil {
		return "", false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return "", false
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("happy-smb-app-root-v1:%d:%d:%s", st.Dev, st.Ino, m.appPath)))
	return hex.EncodeToString(sum[:]), true
}

// Revalidate a specific approving owner, not just the fact that some local
// owner exists. New login sessions may read the same valid saved grant.
func (g *Gateway) savedSMBWritableOwner(o smbSavedOwner) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.savedSMBWritableOwnerLocked(o)
}
func (g *Gateway) savedSMBWritableOwnerLocked(o smbSavedOwner) bool {
	if g == nil {
		return false
	}
	b := g.state.Identity
	if g.closed || g.state.WriteBlocked || b == nil || o.Actor == "" || o.Epoch != b.Epoch() {
		return false
	}
	a, err := b.Resolve(o.Actor, o.AuthVersion)
	return err == nil && a.Role == "owner" && !a.Scoped
}

func smbSelectionOwner(raw []byte) smbSavedOwner {
	var saved nativeSMBWritableSelection
	if json.Unmarshal(raw, &saved) != nil || saved.Schema != smbSavedWritableSchema {
		return smbSavedOwner{}
	}
	return saved.Owner
}

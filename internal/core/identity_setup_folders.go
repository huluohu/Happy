package core

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"happy.local/happy/internal/identity"
)

// setupMediaTimeout bounds the one-shot publication of the first owner's
// library. It is not the request's deadline: the browser closing must not
// leave a half-published library behind.
const setupMediaTimeout = 2 * time.Minute

// enrollSetupMedia registers the user-files directory mounted beside the
// application as the first owner's folder library. Nothing mounted is not an
// error; a directory that is there but unusable is, and leaves no trace.
func (g *Gateway) enrollSetupMedia(owner identity.Account, epoch string) error {
	if _, e := os.Lstat(g.setupMediaRoot); os.IsNotExist(e) {
		return nil
	}
	c, e := g.liveFolderCustody()
	if e != nil {
		return e
	}
	defer c.release()
	ctx, cancel := context.WithTimeout(context.Background(), setupMediaTimeout)
	defer cancel()
	admit := func() error {
		if g.state.Identity == nil || g.state.Identity.Epoch() != epoch {
			return fail("folders_enrollment_cancelled")
		}
		if a, e := g.state.Identity.Resolve(owner.ID, owner.AuthVersion); e != nil || a.Role != "owner" {
			return fail("folders_enrollment_cancelled")
		}
		return nil
	}
	return c.enrollFoldersAs(ctx, owner.ID, epoch, admit, g.setupMediaRoot, "", func(LocalFolderEnrollmentPlan) bool { return true }, nil)
}

// liveFolderCustody presents the running gateway's own state directory the
// way OpenLocalIdentity presents a stopped one, so the first folder library is
// created and published by the code offline enrollment uses. The gateway
// already holds the state lock; the view borrows it and is only released,
// never closed.
func (g *Gateway) liveFolderCustody() (*LocalIdentity, error) {
	g.mu.Lock()
	closed, path := g.closed, g.path
	g.mu.Unlock()
	absolute, e := filepath.Abs(filepath.Dir(path))
	if closed || e != nil || filepath.Clean(absolute) != absolute {
		return nil, fail("local_custody_unavailable")
	}
	expected, e := os.Lstat(absolute)
	if e != nil || !expected.IsDir() || expected.Mode()&os.ModeSymlink != 0 || expected.Mode().Perm() != 0700 {
		return nil, fail("local_custody_unavailable")
	}
	directory, e := filepath.EvalSymlinks(absolute)
	if e != nil || directory != absolute {
		return nil, fail("local_custody_unavailable")
	}
	if e = localCheckAncestry(directory, false); e != nil {
		return nil, e
	}
	root, e := os.OpenRoot(directory)
	if e != nil {
		return nil, fail("local_custody_unavailable")
	}
	bad := func(e error) (*LocalIdentity, error) { root.Close(); return nil, e }
	current, e := root.Stat(".")
	if e != nil || !os.SameFile(expected, current) {
		return bad(fail("local_custody_unavailable"))
	}
	lockInfo, e := g.lock.Stat()
	named, ne := root.Lstat("state.json.lock")
	if e != nil || ne != nil || !localPrivateFile(g.lock, lockInfo) || !os.SameFile(lockInfo, named) {
		return bad(fail("local_file_unsafe"))
	}
	source, e := localRead(root, "state.json", stateMaxBytes)
	if e != nil {
		return bad(e)
	}
	marker, e := localRead(root, "state.json.identity-required", 128)
	if e != nil {
		clear(source)
		return bad(e)
	}
	pending, e := localRead(root, localJournalName, stateMaxBytes+8192)
	if e != nil {
		clear(source)
		clear(marker)
		return bad(e)
	}
	view := &LocalIdentity{localIdentityData: &localIdentityData{
		g: g, root: root, directory: directory, directoryInfo: current,
		source: source, marker: marker, pending: pending, expires: g.now().Add(time.Minute),
	}}
	if e := view.checkLocked(); e != nil {
		view.release()
		return nil, e
	}
	return view, nil
}

// release drops a view obtained from liveFolderCustody. The gateway keeps its
// lock, its state and everything else the view referred to.
func (c *LocalIdentity) release() {
	if c == nil || c.localIdentityData == nil {
		return
	}
	if c.root != nil {
		c.root.Close()
	}
	clear(c.source)
	clear(c.marker)
	clear(c.pending)
	c.localIdentityData = nil
}

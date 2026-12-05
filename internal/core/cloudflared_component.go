package core

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"happy.local/happy/internal/cloudflaredmanager"
)

// CloudflaredComponent owns the verified official component and native custody
// descriptors. Only explicit startup code may open it; no public config or HTTP
// request may select a native path or install/download an executable.
type CloudflaredComponent struct {
	component *cloudflaredmanager.Component
	root      *os.Root
	directory *os.File
	closeOnce sync.Once
}

func (*CloudflaredComponent) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private verified cloudflared installation]")
}
func (*CloudflaredComponent) MarshalJSON() ([]byte, error) {
	return []byte(`{"component":"cloudflared"}`), nil
}

// OpenCloudflaredComponent admits a pre-existing canonical owner-private0500
// official executable in a0700 directory. It creates no file/directory and uses
// the existing reviewed ACL/ancestry primitives, not a caller-supplied callback.
// Current exported behavior remains official version/offline ingress only.
func OpenCloudflaredComponent(ctx context.Context, path string) (*CloudflaredComponent, error) {
	return openCloudflaredComponent(ctx, path, false)
}

// OpenRestrictedCloudflaredComponent explicitly selects the reviewed modified
// local-only candidate. No preparation or startup action launches it.
func OpenRestrictedCloudflaredComponent(ctx context.Context, path string) (*CloudflaredComponent, error) {
	return openCloudflaredComponent(ctx, path, true)
}
func openCloudflaredComponent(ctx context.Context, path string, restricted bool) (*CloudflaredComponent, error) {
	bad := func() (*CloudflaredComponent, error) { return nil, fail("cloudflared_component_unavailable") }
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return bad()
	}
	parent := filepath.Dir(path)
	root, e := openLocalPrivateInputRoot(parent)
	if e != nil {
		return bad()
	}
	directory, e := root.Open(".")
	if e != nil {
		root.Close()
		return bad()
	}
	good := false
	defer func() {
		if !good {
			directory.Close()
			root.Close()
		}
	}()
	before, e := directory.Stat()
	if e != nil {
		return bad()
	}
	entry, e := root.Lstat(filepath.Base(path))
	if e != nil || entry.Mode() != 0500 {
		return bad()
	}
	custody := func(file *os.File) bool {
		actual, e := file.Stat()
		if e != nil || !os.SameFile(entry, actual) || actual.Mode() != 0500 || !singleLink(actual) || !localDescriptorACL(file) {
			return false
		}
		uid, ok := localOwner(actual)
		if !ok || uid != uint64(os.Geteuid()) {
			return false
		}
		dir, e := directory.Stat()
		if e != nil || !os.SameFile(before, dir) || dir.Mode() != os.ModeDir|0700 || !localDescriptorACL(directory) {
			return false
		}
		uid, ok = localOwner(dir)
		if !ok || uid != uint64(os.Geteuid()) {
			return false
		}
		current, e := os.Lstat(parent)
		return e == nil && os.SameFile(before, current) && localCheckAncestry(parent, false) == nil
	}
	opener := cloudflaredmanager.Open
	if restricted {
		opener = cloudflaredmanager.OpenRestricted
	}
	component, e := opener(ctx, cloudflaredmanager.Installation{BinaryPath: path, Custody: custody})
	if e != nil {
		return bad()
	}
	good = true
	return &CloudflaredComponent{component: component, root: root, directory: directory}, nil
}
func (c *CloudflaredComponent) Metadata() cloudflaredmanager.Metadata {
	if c == nil || c.component == nil {
		return cloudflaredmanager.Metadata{}
	}
	return c.component.Metadata()
}
func (c *CloudflaredComponent) ValidateIngress(ctx context.Context, d cloudflaredmanager.Definition) error {
	if c == nil || c.component == nil {
		return fail("cloudflared_component_unavailable")
	}
	return c.component.ValidateIngress(ctx, d)
}
func (c *CloudflaredComponent) Close(ctx context.Context) error {
	if c == nil || c.component == nil {
		return nil
	}
	if e := c.component.Close(ctx); e != nil {
		return e
	}
	c.closeOnce.Do(func() { c.directory.Close(); c.root.Close() })
	return nil
}

//go:build linux

package core

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
)

// nativeSMBSetupCustody is a read-only, process-local witness for an explicitly
// selected startup profile. It conveys neither listener nor write permission.
// Never serialize this witness, its paths, or a credential fingerprint.
type nativeSMBSetupCustody struct {
	mu           sync.Mutex
	startup      *NativeSMBStartup
	profileMount smbSetupMountStamp
	profile      NativeSMBProfile
	media        *os.File
	mediaPin     func(*os.File) error
	credential   *smbSetupCredential
	revoked      bool
}

type smbSetupCredential struct {
	root   *os.Root
	file   *os.File
	mount  smbSetupMountStamp
	digest [32]byte
}

type smbSetupMountStamp struct{ parent, leaf uint64 }

func readSMBSetupMountStamp(root *os.Root, file *os.File) (smbSetupMountStamp, bool) {
	dir, err := siteOpen(root, ".")
	if err != nil {
		return smbSetupMountStamp{}, false
	}
	defer dir.Close()
	a, e := dlnaMountID(dir)
	b, x := dlnaMountID(file)
	// A host path may not use an individually rebound file as authority.
	return smbSetupMountStamp{a, b}, e == nil && x == nil && a != 0 && a == b
}

func sameSMBSetupPrivateFile(aRoot *os.Root, aFile *os.File, bRoot *os.Root, bFile *os.File) bool {
	a, e := aRoot.Stat(".")
	b, f := bRoot.Stat(".")
	c, g := aFile.Stat()
	d, h := bFile.Stat()
	return e == nil && f == nil && g == nil && h == nil && os.SameFile(a, b) && os.SameFile(c, d)
}

func (c *smbSetupCredential) close() {
	if c.file != nil {
		c.file.Close()
	}
	if c.root != nil {
		c.root.Close()
	}
	clear(c.digest[:])
}

func openSMBSetupCredential(path string) (*smbSetupCredential, error) {
	c := &smbSetupCredential{}
	bad := func() (*smbSetupCredential, error) {
		c.close()
		return nil, fail("smb_setup_custody_unavailable")
	}
	if canonical, err := filepath.EvalSymlinks(path); err != nil || canonical != path {
		return bad()
	}
	var err error
	c.root, err = openLocalPrivateInputRoot(filepath.Dir(path))
	if err != nil {
		return bad()
	}
	name := filepath.Base(path)
	c.file, err = siteOpen(c.root, name)
	if err != nil {
		return bad()
	}
	info, err := c.file.Stat()
	if err != nil || !localPrivateFile(c.file, info) || info.Size() > 512 {
		return bad()
	}
	raw, err := io.ReadAll(io.LimitReader(c.file, 513))
	defer clear(raw)
	if err != nil || len(raw) > 512 || int64(len(raw)) != info.Size() {
		return bad()
	}
	if _, _, err = decodeSMBLocalCredential(raw); err != nil {
		return bad()
	}
	after, err := c.root.Lstat(name)
	parent, pe := c.root.Stat(".")
	named, ne := os.Lstat(filepath.Dir(path))
	if err != nil || pe != nil || ne != nil || !privateFileSame(info, after) ||
		!localPrivateFile(c.file, after) || !os.SameFile(parent, named) || !privateFileDirectory(named) {
		return bad()
	}
	var mounted bool
	c.mount, mounted = readSMBSetupMountStamp(c.root, c.file)
	if !mounted {
		return bad()
	}
	c.digest = sha256.Sum256(raw)
	return c, nil
}

func (c *smbSetupCredential) current(path string) bool {
	now, err := openSMBSetupCredential(path)
	if err != nil {
		return false
	}
	defer now.close()
	return c.mount == now.mount && c.digest == now.digest &&
		sameSMBSetupPrivateFile(c.root, c.file, now.root, now.file)
}

// openNativeSMBSetupCustody is the preflight for a future owner setup grant.
// Inputs must be selected by the local launcher, never by a management
// request. Only the fixed default read-only share and its fixed credential
// are supported; legacy or more complex startup is not modified.
func openNativeSMBSetupCustody(path, digest, data, managementPort string) (*nativeSMBSetupCustody, error) {
	c := &nativeSMBSetupCustody{}
	bad := func() (*nativeSMBSetupCustody, error) {
		c.Close()
		return nil, fail("smb_setup_custody_unavailable")
	}
	p, startup, err := OpenNativeSMBStartup(path, data, managementPort)
	c.startup = startup
	if err != nil || !startup.MatchesProfileSHA256(digest) ||
		p.Version != 1 || p.DedicatedAccountTransports || p.PrivateLAN != nil || p.PersistentWorkspace != nil ||
		len(p.AdditionalShares) != 0 || len(p.ReaderCredentialFiles) != 0 {
		return bad()
	}
	var mounted bool
	c.profileMount, mounted = readSMBSetupMountStamp(startup.parent, startup.file)
	if !mounted {
		return bad()
	}
	c.profile = p
	c.mediaPin, err = ownedFolderNativeMediaPin(data, p.Directory)
	if err != nil {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(p.Directory)
	if err != nil {
		return bad()
	}
	c.media, err = siteOpen(root, ".")
	root.Close()
	if err != nil {
		return bad()
	}
	c.credential, err = openSMBSetupCredential(p.CredentialFile)
	if err != nil {
		return bad()
	}
	media, me := c.media.Stat()
	info, ce := c.credential.file.Stat()
	profile, pe := c.startup.file.Stat()
	if me != nil || ce != nil || pe != nil {
		return bad()
	}
	m, mok := privateFileDevice(media)
	k, kok := privateFileDevice(info)
	pd, pok := privateFileDevice(profile)
	if !mok || !kok || !pok || m == k || m == pd || !c.Current() {
		return bad()
	}
	return c, nil
}

// Current revalidates the same local custody. A valid return is only an
// observation, not a promise the inputs remain current after this call.
func (c *nativeSMBSetupCustody) profileCurrent() bool {
	p, now, err := OpenNativeSMBStartup(c.startup.path, c.startup.data, c.startup.managementPort)
	if err != nil {
		return false
	}
	defer now.Close()
	mount, ok := readSMBSetupMountStamp(now.parent, now.file)
	return ok && mount == c.profileMount && now.digest == c.startup.digest && reflect.DeepEqual(p, c.profile) &&
		sameSMBSetupPrivateFile(c.startup.parent, c.startup.file, now.parent, now.file)
}

func (c *nativeSMBSetupCustody) Current() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked || c.startup == nil {
		return false
	}
	c.revoked = !c.profileCurrent() || c.mediaPin(c.media) != nil ||
		!c.credential.current(c.profile.CredentialFile)
	return !c.revoked
}

func (c *nativeSMBSetupCustody) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.startup != nil {
		c.startup.Close()
		c.startup = nil
	}
	if c.media != nil {
		c.media.Close()
		c.media = nil
	}
	if c.credential != nil {
		c.credential.close()
		c.credential = nil
	}
	c.profile = NativeSMBProfile{}
	c.mediaPin = nil
}

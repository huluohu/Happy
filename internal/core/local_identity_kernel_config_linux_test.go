//go:build linux

package core

import (
	"bytes"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func linuxProofRootModel() linuxKernelConfigFD {
	return linuxKernelConfigFD{FS: unix.PROC_SUPER_MAGIC, Mode: unix.S_IFDIR | 0555, Ino: 1, MountID: 123, Mask: linuxKernelConfigStatxMask, DevMinor: 9}
}
func linuxProofConfigModel() linuxKernelConfigFD {
	f := linuxProofRootModel()
	f.Mode = unix.S_IFREG | 0444
	f.Ino = 55
	return f
}

// These are pure metadata MODELS, not native forged-proc/mount attacks.
func TestLinuxKernelConfigMetadataModels(t *testing.T) {
	r, c := linuxProofRootModel(), linuxProofConfigModel()
	if !linuxKernelRootValid(r) || !linuxKernelConfigValid(r, c) {
		t.Fatal("valid metadata model refused")
	}
	for _, which := range []string{"root", "config"} {
		for _, field := range []string{"filesystem", "type", "mount-mask", "inode-mask", "type-mask", "mode-mask", "zero-mount", "inode", "mount", "major", "minor", "mode", "write-mode"} {
			t.Run(which+"-"+field, func(t *testing.T) {
				f := c
				if which == "root" {
					f = r
				}
				switch field {
				case "filesystem":
					f.FS = unix.TMPFS_MAGIC
				case "type":
					f.Mode = unix.S_IFLNK | 0444
				case "mount-mask":
					f.Mask &^= unix.STATX_MNT_ID
				case "inode-mask":
					f.Mask &^= unix.STATX_INO
				case "type-mask":
					f.Mask &^= unix.STATX_TYPE
				case "mode-mask":
					f.Mask &^= unix.STATX_MODE
				case "zero-mount":
					f.MountID = 0
				case "inode":
					f.Ino++
				case "mount":
					f.MountID++
				case "major":
					f.DevMajor++
				case "minor":
					f.DevMinor++
				case "mode":
					f.Mode = unix.S_IFREG | 0400
				case "write-mode":
					f.Mode = unix.S_IFREG | 0644
				}
				got := linuxKernelConfigValid(r, f)
				want := field == "inode"
				if which == "root" {
					got = linuxKernelRootValid(f)
					want = field == "mount" || field == "major" || field == "minor"
				}
				if got != want {
					t.Fatalf("model accepted=%t want=%t", got, want)
				}
			})
		}
	}
	if linuxKernelConfigValid(linuxKernelConfigFD{}, c) {
		t.Fatal("unverified root accepted")
	}
}

func TestLinuxKernelConfigSyscallFailureModels(t *testing.T) {
	// Prewarm the real parser entry, then require every source check below anew.
	if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(linuxProofConfig))); e != nil {
		t.Fatal(e)
	}
	r, c := linuxProofRootModel(), linuxProofConfigModel()
	for _, name := range []string{"valid", "open-enosys", "open-eperm", "open-einval", "statx-enosys", "statx-eperm", "statx-incomplete", "changed-root", "changed-config", "restat-error", "invalid-root", "parse-error"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "model-config.gz")
			data := linuxProofGzip(linuxProofConfig)
			if name == "parse-error" {
				data = []byte("invalid gzip")
			}
			if e := os.WriteFile(path, data, 0600); e != nil {
				t.Fatal(e)
			}
			calls, opens := 0, 0
			ops := linuxKernelConfigOps{
				facts: func(fd int) (linuxKernelConfigFD, error) {
					calls++
					if calls == 1 {
						switch name {
						case "statx-enosys":
							return linuxKernelConfigFD{}, unix.ENOSYS
						case "statx-eperm":
							return linuxKernelConfigFD{}, unix.EPERM
						case "statx-incomplete":
							f := c
							f.Mask &^= unix.STATX_MNT_ID
							return f, nil
						}
						return c, nil
					}
					if name == "restat-error" {
						return linuxKernelConfigFD{}, unix.EIO
					}
					if fd == 777 {
						f := r
						if name == "changed-root" {
							f.Ino++
						}
						return f, nil
					}
					f := c
					if name == "changed-config" {
						f.Ino++
					}
					return f, nil
				},
				openat2: func(root int, nameArg string, how *unix.OpenHow) (int, error) {
					opens++
					if root != 777 || nameArg != "config.gz" || how.Resolve != linuxKernelConfigResolve || how.Flags != unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK {
						t.Fatalf("unexpected resolver args: %d %s %+v", root, nameArg, how)
					}
					switch name {
					case "open-enosys":
						return -1, unix.ENOSYS
					case "open-eperm":
						return -1, unix.EPERM
					case "open-einval":
						return -1, unix.EINVAL
					}
					return unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				},
			}
			before := r
			if name == "invalid-root" {
				before.Ino = 2
			}
			got := linuxTmpfsACLProofAt(777, before, ops)
			if got != (name == "valid") {
				t.Fatalf("model result=%t; open calls=%d facts calls=%d", got, opens, calls)
			}
			if name == "valid" && (opens != 1 || calls != 3) {
				t.Fatalf("warm success skipped fresh open/facts: opens=%d facts=%d", opens, calls)
			}
			if name == "invalid-root" && opens != 0 {
				t.Fatal("invalid root reached resolver")
			}
		})
	}
}

func TestLinuxKernelConfigResolverFailureModels(t *testing.T) {
	for _, e := range []error{unix.ENOSYS, unix.EPERM, unix.EINVAL, unix.EXDEV, unix.ELOOP} {
		t.Run(e.Error(), func(t *testing.T) {
			calls := 0
			f, got := linuxOpenKernelConfigAt(12, "config.gz", func(root int, name string, how *unix.OpenHow) (int, error) {
				calls++
				if root != 12 || name != "config.gz" || how.Resolve != linuxKernelConfigResolve {
					t.Fatal("wrong syscall args")
				}
				return -1, e
			})
			if f != nil || !errors.Is(got, e) || calls != 1 {
				t.Fatalf("silent fallback: file=%v error=%v calls=%d", f, got, calls)
			}
		})
	}
}

func TestLinuxKernelConfigRealRootAndResolver(t *testing.T) {
	if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(linuxProofConfig))); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{t.TempDir(), "/proc/" + strconv.Itoa(os.Getpid()), "/proc/self"} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if e != nil {
				if path != "/proc/self" {
					t.Fatal(e)
				}
				return
			}
			defer unix.Close(fd)
			facts, e := linuxKernelConfigFacts(fd)
			if e != nil {
				t.Fatal(e)
			}
			if linuxKernelRootValid(facts) || linuxTmpfsACLProofAt(fd, facts, linuxKernelConfigOps{linuxKernelConfigFacts, unix.Openat2}) {
				t.Fatalf("real fake/subdir root accepted %+v", facts)
			}
		})
	}
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "file"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("file", filepath.Join(dir, "link")); e != nil {
		t.Fatal(e)
	}
	root, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(root)
	for _, name := range []string{"link", "../", "/proc/config.gz"} {
		t.Run(name, func(t *testing.T) {
			f, e := linuxOpenKernelConfigAt(root, name, unix.Openat2)
			if e == nil {
				f.Close()
				t.Fatal("unsafe traversal accepted")
			}
		})
	}
	f, e := linuxOpenKernelConfigAt(root, "file", unix.Openat2)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	got := make([]byte, 7)
	if _, e := f.Read(got); e != nil || !bytes.Equal(got, []byte("fixture")) {
		t.Fatal("relative same-mount control failed", e)
	}
	if _, e := linuxKernelConfigFacts(-1); e == nil {
		t.Fatal("invalid fd accepted")
	}
}

func TestLinuxKernelConfigRealExistingMountBoundary(t *testing.T) {
	// Existing mounts only. This is NOT a per-file overmount/concurrent attack.
	for _, pair := range [][2]string{{"/proc", "sys"}, {"/proc", "irq"}, {"/workspace/scratch", "eebecaa11178"}} {
		root, e := unix.Open(pair[0], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if e != nil {
			continue
		}
		target, e := unix.Open(filepath.Join(pair[0], pair[1]), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if e != nil {
			unix.Close(root)
			continue
		}
		a, ae := linuxKernelConfigFacts(root)
		b, be := linuxKernelConfigFacts(target)
		unix.Close(target)
		if ae != nil || be != nil || a.FS != b.FS || a.DevMajor != b.DevMajor || a.DevMinor != b.DevMinor || a.MountID == b.MountID {
			unix.Close(root)
			continue
		}
		f, e := linuxOpenKernelConfigAt(root, pair[1], unix.Openat2)
		unix.Close(root)
		if e == nil {
			f.Close()
			t.Fatal("NO_XDEV crossed existing same-FS mount")
		}
		if !errors.Is(e, unix.EXDEV) {
			t.Fatalf("not verified NO_XDEV: %v", e)
		}
		t.Logf("NATIVE existing mount EXDEV: %s/%s root=%+v target=%+v", pair[0], pair[1], a, b)
		return
	}
	t.Skip("no existing same-device/different-mount fixture; no mount created")
}

func TestLinuxKernelConfigCurrentKernel(t *testing.T) {
	root, e := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(root)
	r, e := linuxKernelConfigFacts(root)
	if e != nil {
		t.Fatal(e)
	}
	if !linuxKernelRootValid(r) {
		t.Fatalf("genuine proc root rejected %+v", r)
	}
	want := linuxTmpfsACLProofAt(root, r, linuxKernelConfigOps{linuxKernelConfigFacts, unix.Openat2})
	got := linuxTmpfsACLCompiledOut()
	if got != want {
		t.Fatal("fixed production entry differs from same-FD proof")
	}
	t.Logf("NATIVE compiled-out proof=%t root=%+v", got, r)
	// Actual tmpfs descriptors independently retain the exact two-errno conjunction.
	f, e := os.Open("/")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	var fs unix.Statfs_t
	if e = unix.Fstatfs(int(f.Fd()), &fs); e != nil {
		t.Fatal(e)
	}
	_, a := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	_, b := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_default", nil)
	expected := localACLObservationAllowed(int64(fs.Type), a, b, func() bool { return got })
	if localDescriptorACL(f) != expected {
		t.Fatal("native descriptor differs from decision")
	}
	t.Logf("NATIVE target fs=%x access=%v default=%v allowed=%t", fs.Type, a, b, expected)
}

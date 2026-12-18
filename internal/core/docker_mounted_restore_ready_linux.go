//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// ServeDockerMountedRestoreReady is the non-serving receiver on the fixed two
// canonical container mount paths. The private protocol supplies only exact
// digests and identities from independently reviewed app/Engine custody.
// It never decides or dispatches to start the restored service.
func ServeDockerMountedRestoreReady(ctx context.Context, in io.Reader, out io.Writer) error {
	refused := fail("docker_mounted_restore_ready_refused")
	if os.Getuid() != 10001 || os.Geteuid() != 10001 || os.Getgid() != 10001 || os.Getegid() != 10001 {
		return refused
	}
	const appPath, mediaPath = "/var/lib/happy", "/var/lib/happy-storage"
	return serveMountedReadyProtocol(ctx, in, out, func(scope mountedReadyScope, current, record func([32]byte) bool) ([32]byte, error) {
		var empty [32]byte
		var held [2]*os.File
		var id [2]string
		for i, path := range []string{appPath, mediaPath} {
			fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			})
			if err != nil {
				return empty, refused
			}
			held[i] = os.NewFile(uintptr(fd), "approved-mounted-readiness-root")
			defer held[i].Close()
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || (coldRestoreRootKey{uint64(st.Dev), st.Ino}) != scope.keys[i] {
				return empty, refused
			}
			id[i] = firstPolicyDataID(held[i])
			if id[i] == "" {
				return empty, refused
			}
		}
		// The helper's Mount IDs are never inferred from the host receipt.
		// The cryptographic witness includes the import and completion pins.
		joined := sha256.Sum256(append(append([]byte("happy-v9-completion-v1:"), scope.pins[2][:]...), scope.pins[3][:]...))
		approval := coldRestoreLockApproval{
			sourceIntent: scope.pins[0], created: scope.pins[1], imported: joined,
			container: scope.pins[4], archive: scope.pins[5], state: scope.pins[6],
			registration: scope.pins[7], index: scope.pins[8], appID: id[0], mediaID: id[1],
			original: [2]coldRestoreRootKey{scope.keys[2], scope.keys[3]},
		}
		stable := func() bool {
			return ctx.Err() == nil && firstPolicyDataID(held[0]) == id[0] && firstPolicyDataID(held[1]) == id[1]
		}
		return publishColdRestoreStateLock(ctx, appPath, mediaPath, approval,
			func(observed coldRestoreLockApproval) bool {
				return stable() && observed == approval && current(empty)
			},
			func(observed coldRestoreLockApproval, witness [32]byte) (func() bool, error) {
				if !stable() || observed != approval || !record(witness) {
					return nil, refused
				}
				// Do not approve a fence based solely on the old pipe response.
				return func() bool { return stable() && current(empty) }, nil
			})
	})
}

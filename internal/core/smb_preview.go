package core

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var smbPreviewPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,511}$`)
var smbPreviewUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// PreviewSMBReadOnlyConfig validates explicit private directories and renders a
// fixed local SMB3 policy. This function does not create directories, enroll
// users, alter their credentials, or start a daemon.
func PreviewSMBReadOnlyConfig(share, state, user string, port int) (string, error) {
	bad := func() (string, error) { return "", fail("smb_preview_invalid") }
	validPath := func(path string) bool {
		return smbPreviewPath.MatchString(path) && filepath.Clean(path) == path
	}
	if !validPath(share) || !validPath(state) || share == state ||
		strings.HasPrefix(share, state+"/") || strings.HasPrefix(state, share+"/") ||
		!ValidNativeSMBAccount(user) ||
		port < 1024 || port > 65535 {
		return bad()
	}
	paths := []string{share, state}
	for _, component := range []string{"pid", "cache", "state", "lock", "private", "ipc"} {
		paths = append(paths, filepath.Join(state, component))
	}
	var checked []os.FileInfo
	for _, path := range paths {
		canonical, err := filepath.EvalSymlinks(path)
		if err != nil || canonical != path {
			return bad()
		}
		root, err := openLocalPrivateInputRoot(path)
		if err != nil {
			return bad()
		}
		info, err := root.Stat(".")
		root.Close()
		if err != nil {
			return bad()
		}
		for _, original := range checked {
			if os.SameFile(original, info) {
				return bad()
			}
		}
		checked = append(checked, info)
	}
	return fmt.Sprintf(`[global]
    server role = standalone server
    workgroup = WORKGROUP
    netbios name = HAPPYSMB
    security = user
    map to guest = never
    server min protocol = SMB3_00
    server signing = mandatory
    interfaces = 127.0.0.1/8
    bind interfaces only = yes
    smb ports = %d
    disable netbios = yes
    server multi channel support = no
    load printers = no
    printing = bsd
    printcap name = /dev/null
    disable spoolss = yes
    pid directory = %s/pid
    cache directory = %s/cache
    state directory = %s/state
    lock directory = %s/lock
    private dir = %s/private
    ncalrpc dir = %s/ipc
    passdb backend = tdbsam:%s/private/passdb.tdb
    log file = %s/samba.log
[happy]
    path = %s
    read only = yes
    guest ok = no
    guest only = no
    browseable = no
    follow symlinks = no
    wide links = no
    valid users = %s
`, port, state, state, state, state, state, state, state, state, share, user), nil
}

// ValidNativeSMBAccount is the exact local profile spelling, not a display name.
func ValidNativeSMBAccount(user string) bool {
	return smbPreviewUser.MatchString(user) && user != "root" && user != "nobody" && user != "guest"
}

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func baiduComposeDataFingerprint(path string) (string, error) {
	refuse := errors.New("baidu_compose_data_fingerprint_unavailable")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || os.Geteuid() == 0 {
		return "", refuse
	}
	resolved, e := filepath.EvalSymlinks(path)
	info, statErr := os.Lstat(path)
	if e != nil || resolved != path || statErr != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return "", refuse
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Ino == 0 {
		return "", refuse
	}
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "happy-baidu-compose-data-v1\x00%d\x00%d", st.Dev, st.Ino))), nil
}

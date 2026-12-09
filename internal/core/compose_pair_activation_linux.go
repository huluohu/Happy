//go:build linux

package core

import "syscall"

func readComposeActivationPin(path string) (composeActivationPin, error) {
	root, err := openLocalPrivateInputRoot(path)
	if err != nil {
		return composeActivationPin{}, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return composeActivationPin{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return composeActivationPin{}, fail("frontend_acme_control_invalid")
	}
	return composeActivationPin{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}, nil
}

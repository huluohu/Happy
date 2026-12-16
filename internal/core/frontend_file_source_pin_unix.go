//go:build linux || darwin

package core

import "syscall"

func frontendFileSourcePinOf(sys any) frontendFileSourcePin {
	if stat, ok := sys.(*syscall.Stat_t); ok {
		return frontendFileSourcePin{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
	}
	return frontendFileSourcePin{}
}

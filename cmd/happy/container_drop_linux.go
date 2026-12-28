//go:build linux

package main

import "syscall"

// containerDropToServiceUser permanently switches the process to the image's
// unprivileged service account. Called once, after the container
// initialization has finished writing into the two mounted directories and
// before the service opens any listener.
func containerDropToServiceUser() error {
	if e := syscall.Setgroups([]int{containerServiceGID}); e != nil {
		return e
	}
	if e := syscall.Setgid(containerServiceGID); e != nil {
		return e
	}
	return syscall.Setuid(containerServiceUID)
}

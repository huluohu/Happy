package main

import "golang.org/x/sys/unix"

func interactiveTermios(fd int) (*unix.Termios, error) { return unix.IoctlGetTermios(fd, unix.TCGETS) }
func setInteractiveTermios(fd int, t *unix.Termios) error {
	if e := unix.IoctlSetTermios(fd, unix.TCSETS, t); e != nil {
		return e
	}
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}

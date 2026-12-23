package main

import "golang.org/x/sys/unix"

func interactiveTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}
func setInteractiveTermios(fd int, t *unix.Termios) error {
	if e := unix.IoctlSetTermios(fd, unix.TIOCSETA, t); e != nil {
		return e
	}
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH)
}

//go:build darwin || linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// readHiddenLine asks once with the echo off, on the controlling terminal.
// A shell without a terminal, as in a script, is refused: passwords do not
// travel through pipes or arguments.
func readHiddenLine(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	saved, e := interactiveTermios(fd)
	if e != nil {
		return "", errors.New("admin_terminal_required")
	}
	hidden := *saved
	hidden.Lflag &^= unix.ECHO
	if e = setInteractiveTermios(fd, &hidden); e != nil {
		return "", errors.New("admin_terminal_required")
	}
	defer func() {
		if e := setInteractiveTermios(fd, saved); e == nil {
			fmt.Fprintln(os.Stderr)
		}
	}()
	fmt.Fprint(os.Stderr, prompt)
	line, e := bufio.NewReader(os.Stdin).ReadString('\n')
	if e != nil && line == "" {
		return "", errors.New("admin_terminal_required")
	}
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	if utf8.RuneCountInString(line) == 0 || utf8.RuneCountInString(line) > 128 {
		return "", errors.New("password_invalid")
	}
	return line, nil
}

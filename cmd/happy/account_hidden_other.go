//go:build !(darwin || linux)

package main

import "errors"

// The reset command is not offered on Windows; the service does not listen
// there either.
func readHiddenLine(string) (string, error) {
	return "", errors.New("admin_socket_unsupported")
}

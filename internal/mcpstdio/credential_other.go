//go:build !linux

package mcpstdio

import "io"

// No unsupported platform silently falls back to unsafe file opening.
func LoadCredentialFile(string) (Credential, error) { return Credential{}, errUnavailable }
func LoadCredentialFD(uintptr) (Credential, error)  { return Credential{}, errUnavailable }

func PrepareStdio(uintptr, uintptr) (io.ReadCloser, DeadlineWriter, error) {
	return nil, nil, errUnavailable
}

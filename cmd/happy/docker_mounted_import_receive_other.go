//go:build !linux

package main

import "io"

func receiveDockerMountedImport(string, string, string, io.Reader) error {
	return errDockerMountedImportReceive
}

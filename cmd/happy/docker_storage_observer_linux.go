//go:build linux

package main

import (
	"happy.local/happy/internal/dockerstorageobserver"
	"io"
)

func observeDockerStorage(args []string, out io.Writer) error {
	return dockerstorageobserver.Observe(args, out)
}

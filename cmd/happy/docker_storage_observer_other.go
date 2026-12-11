//go:build !linux

package main

import (
	"errors"
	"io"
)

func observeDockerStorage(_ []string, _ io.Writer) error {
	return errors.New("docker_storage_observer_unsupported")
}

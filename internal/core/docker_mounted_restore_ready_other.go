//go:build !linux

package core

import (
	"context"
	"io"
)

func ServeDockerMountedRestoreReady(context.Context, io.Reader, io.Writer) error {
	return fail("docker_mounted_restore_ready_refused")
}

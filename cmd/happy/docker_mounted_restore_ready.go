package main

import (
	"context"
	"errors"
	"io"
	"time"

	"happy.local/happy/internal/core"
)

const dockerMountedRestoreReadyCommand = "docker-mounted-restore-ready"

var errDockerMountedRestoreReady = errors.New("docker_mounted_restore_ready_refused")

func runDockerMountedRestoreReady(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 0 || in == nil || out == nil {
		return errDockerMountedRestoreReady
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return superviseMountedRestoreReady(ctx, func() error { return core.ServeDockerMountedRestoreReady(ctx, in, out) })
}

// Only the dedicated native CLI calls this. If the attaching peer holds open
// a stalled pipe, returning lets main exit and the kernel release the lock;
// closing an already blocked Linux read in another goroutine is not assumed.
func superviseMountedRestoreReady(ctx context.Context, operation func() error) error {
	result := make(chan error, 1)
	go func() { result <- operation() }()
	select {
	case err := <-result:
		if ctx.Err() != nil {
			return errDockerMountedRestoreReady
		}
		return err
	case <-ctx.Done():
		return errDockerMountedRestoreReady
	}
}

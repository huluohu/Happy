//go:build !darwin && !linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
)

func runLocalInteractive(context.Context, string, string, io.Writer, *os.File) error {
	return errors.New("local_identity_platform_unavailable")
}

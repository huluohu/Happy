//go:build !linux

package main

import (
	"context"
	"happy.local/happy/internal/server"
)

func configureManagedFRPVisitor(_ context.Context, _ *server.Server, _ string, _ int) func() {
	return func() {}
}

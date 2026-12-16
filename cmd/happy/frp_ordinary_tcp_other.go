//go:build !linux

package main

import (
	"context"
	"errors"

	"happy.local/happy/internal/server"
)

func configureOrdinaryFRPTCP(context.Context, *server.Server, string, string, []int) (func(), []int, error) {
	return nil, nil, errors.New("frp_ordinary_linux_required")
}

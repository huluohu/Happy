//go:build !linux

package main

import (
	"context"
	"errors"
	"io"

	"happy.local/happy/internal/server"
)

func configureOrdinaryFRPTCP(context.Context, *server.Server, string, string, []int) (func(), []int, error) {
	return nil, nil, errors.New("frp_ordinary_linux_required")
}

type ordinaryHostGrant struct{ Profile string }

func loadOrdinaryHostGrant(string) (*ordinaryHostGrant, error) { return nil, nil }
func (*ordinaryHostGrant) validateListen(string) bool          { return false }
func runOrdinaryHostApprove([]string, io.Writer) error         { return errOrdinaryHostGrant }
func configureBoundOrdinaryFRPTCP(context.Context, *server.Server, string, string, []int, *ordinaryHostGrant) (func(), []int, error) {
	return nil, nil, errOrdinaryHostGrant
}
func (*ordinaryHostGrant) preflight([]int) error { return errOrdinaryHostGrant }

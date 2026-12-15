//go:build !linux || (happy_managed_stcp_helper && !happy_managed_stcp_owner)

package main

import (
	"context"
	"happy.local/happy/internal/server"
)

func configureOwnerSTCP(context.Context, *server.Server, string, bool) (func(), error) {
	return func() {}, nil
}

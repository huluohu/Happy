//go:build linux

// Package bootstrap joins the explicitly selected native process to the
// protected root startup lease. It does not expose credential paths or flags.
package bootstrap

import (
	"context"

	"happy.local/happy/internal/core"
	"happy.local/happy/packaging/native/linux-systemd/internal/native"
)

func ReadBaiduManagedForProduct(ctx context.Context) (core.BaiduNativeProfile, error) {
	return native.ReadBaiduManagedForProduct(ctx)
}

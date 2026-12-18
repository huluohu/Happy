//go:build !linux

package bootstrap

import (
	"context"
	"errors"

	"happy.local/happy/internal/core"
)

func ReadBaiduManagedForProduct(context.Context) (core.BaiduNativeProfile, error) {
	return core.BaiduNativeProfile{}, errors.New("native_platform_required")
}

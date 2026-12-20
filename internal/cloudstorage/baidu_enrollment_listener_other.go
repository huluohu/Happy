//go:build !linux

package cloudstorage

import "context"

const BaiduContainerCallbackDirectory = ""

func StartBaiduContainerEnrollment(context.Context, func(context.Context, string, BaiduManagedReadOnlyMaterial) bool) (func(), error) {
	return nil, ErrUnsupported
}

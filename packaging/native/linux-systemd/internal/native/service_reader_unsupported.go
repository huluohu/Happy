//go:build !linux

package native

import "errors"

func NewServiceReader() (ServiceReader, error) { return nil, errors.New("native_platform_required") }

func NewBaiduManagedServiceReader() (ServiceReader, error) {
	return nil, errors.New("native_platform_required")
}

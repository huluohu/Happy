//go:build !linux

package native

import "errors"

func NewControllerHost() (ControllerHost, error) { return nil, errors.New("native_platform_required") }

//go:build !linux

package cloudinference

func OpenFromFD(_ int) (*Provider, error) { return nil, ErrUnavailable }

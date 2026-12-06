//go:build !linux

package cloudstorage

import (
	"context"
	"net"
)

func validBaiduRelayDir(string) bool                              { return false }
func openBaiduRelaySocket(string) (net.Listener, error)           { return nil, ErrUnsupported }
func RunBaiduCallbackRelay(context.Context, string, string) error { return ErrUnsupported }

//go:build linux

package cloudstorage

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"
)

// This directory is inside the container-only volatile filesystem, never
// a path supplied by a browser, host argument or provider response.
const baiduContainerCallbackDir = BaiduContainerCallbackDirectory

func readBaiduContainerCallback(ctx context.Context, callback string, input io.Reader) baiduCallbackOutcome {
	dir := baiduContainerCallbackDir
	initial, _, err := baiduRelayDir(dir)
	if err != nil {
		return baiduCallbackInactive
	}
	transport := &http.Transport{
		DisableKeepAlives: true, ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialBaiduPrivateEndpoint(ctx, dir, initial)
		},
	}
	defer transport.CloseIdleConnections()
	return baiduCallbackStreamResult(ctx, callback, input, transport)
}

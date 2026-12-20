//go:build linux

package cloudstorage

import (
	"context"
	"errors"
	"os"
	"sync"
)

// These live only in the qualified container's existing /tmp tmpfs.
// Neither directory is included in an application or user-file backup.
const baiduContainerEnrollmentDir = "/tmp/happy-baidu-directory-enrollment"
const BaiduContainerCallbackDirectory = "/tmp/happy-baidu-directory-callback"

func StartBaiduContainerEnrollment(parent context.Context, stage func(context.Context, string, BaiduManagedReadOnlyMaterial) bool) (func(), error) {
	if parent == nil || parent.Err() != nil || stage == nil || !baiduVolatileContainerFilesystem() {
		return nil, ErrInvalid
	}
	for _, d := range []string{baiduContainerEnrollmentDir, BaiduContainerCallbackDirectory} {
		if err := os.Mkdir(d, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, ErrProvider
		}
		if !validBaiduRelayDir(d) {
			return nil, ErrProvider
		}
	}
	l, err := openBaiduRelaySocket(baiduContainerEnrollmentDir)
	if err != nil {
		return nil, ErrProvider
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	go func() {
		defer close(done)
		defer stop()
		defer cancel()
		defer l.Close()
		var workers sync.WaitGroup
		defer workers.Wait()
		slots := make(chan struct{}, 4)
		for ctx.Err() == nil {
			conn, err := l.Accept()
			if err != nil {
				cancel()
				return
			}
			select {
			case slots <- struct{}{}:
				workers.Go(func() { defer func() { <-slots }(); serveBaiduEnrollmentPipe(ctx, conn, stage) })
			default:
				_ = conn.Close()
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

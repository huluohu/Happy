//go:build linux

package cloudstorage

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
)

// These live only in the qualified container's existing /tmp tmpfs.
// Neither directory is included in an application or user-file backup.
const baiduContainerEnrollmentDir = "/tmp/happy-baidu-directory-enrollment"
const baiduContainerSyncEnrollmentDir = "/tmp/happy-baidu-directory-sync"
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
	return startBaiduPrivateContainerSocket(parent, baiduContainerEnrollmentDir, func(ctx context.Context, conn net.Conn) {
		serveBaiduEnrollmentPipe(ctx, conn, stage)
	})
}

func StartBaiduContainerSyncEnrollment(parent context.Context, stage BaiduContainerSyncStage) (func(), error) {
	if parent == nil || parent.Err() != nil || stage == nil || !baiduVolatileContainerFilesystem() {
		return nil, ErrInvalid
	}
	if err := os.Mkdir(baiduContainerSyncEnrollmentDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrProvider
	}
	if !validBaiduRelayDir(baiduContainerSyncEnrollmentDir) || !validBaiduRelayDir(BaiduContainerCallbackDirectory) {
		return nil, ErrProvider
	}
	return startBaiduPrivateContainerSocket(parent, baiduContainerSyncEnrollmentDir, func(ctx context.Context, conn net.Conn) {
		serveBaiduSyncEnrollmentPipe(ctx, conn, func(setup context.Context, ticket string, material BaiduManagedReadOnlyMaterial, journal *baiduHostJournalClient, retire func()) bool {
			if setup.Err() != nil {
				return false
			}
			c, err := newBaiduRelayedHostJournalBrowser(material.ClientID, material.Secret, material.Callback,
				material.Folder, BaiduContainerCallbackDirectory, journal, baiduVolatileContainerFilesystem, true)
			return err == nil && setup.Err() == nil && stage(setup, ticket, material.Callback, c, retire)
		})
	})
}

func startBaiduPrivateContainerSocket(parent context.Context, dir string, handler func(context.Context, net.Conn)) (func(), error) {
	l, err := openBaiduRelaySocket(dir)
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
				workers.Go(func() { defer func() { <-slots }(); handler(ctx, conn) })
			default:
				_ = conn.Close()
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

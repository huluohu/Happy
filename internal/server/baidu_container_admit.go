package server

import (
	"context"
	"net/url"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

// ConfigureBaiduContainerEnrollment binds the local-only enrollment
// transport. The startup caller, not an HTTP client, establishes that this
// is the qualified split-storage managed HTTPS container.
func (s *Server) ConfigureBaiduContainerEnrollment(ctx context.Context) (func(), error) {
	origin, e := url.Parse(s.origin)
	if e != nil || !s.requireTLS || origin.Scheme != "https" ||
		origin.Hostname() != "localhost" || origin.Port() == "" || s.gateway.AuthenticationMode() != "local-account" ||
		s.regionalStorage["baidu"] != nil || s.managedBaidu != nil || s.containerBaidu != nil {
		return nil, cloudstorage.ErrInvalid
	}
	slot := new(baiduContainerOwner)
	closeSlot, err := cloudstorage.StartBaiduContainerEnrollment(ctx, func(ctx context.Context, ticket string, material cloudstorage.BaiduManagedReadOnlyMaterial) bool {
		cb, e := url.Parse(material.Callback)
		if e != nil || ctx.Err() != nil || cb.Port() == origin.Port() {
			return false
		}
		connection, e := cloudstorage.NewBaiduRelayedDirectoryBrowser(material.ClientID, material.Secret, material.Callback, material.Folder, cloudstorage.BaiduContainerCallbackDirectory)
		return e == nil && ctx.Err() == nil && slot.bootstrap.stage(ticket, connection, time.Now())
	})
	if err != nil {
		return nil, err
	}
	closeSync, syncErr := cloudstorage.StartBaiduContainerSyncEnrollment(ctx, func(ctx context.Context, ticket, callback string, c *cloudstorage.BrowserConnection, retire func()) bool {
		cb, err := url.Parse(callback)
		return err == nil && cb.Port() != origin.Port() && ctx.Err() == nil &&
			slot.bootstrap.stageAccess(ticket, baiduContainerSync, c, retire, time.Now())
	})
	// A local sync endpoint failure does not affect the established read-only path.
	slot.syncEnrollment = syncErr == nil
	s.containerBaidu = slot
	return func() {
		if closeSync != nil {
			closeSync()
		}
		closeSlot()
	}, nil
}

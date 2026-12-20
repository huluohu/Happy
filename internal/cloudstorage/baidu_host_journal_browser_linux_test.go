//go:build linux

package cloudstorage

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestBaiduHostJournalBrowserFencesScheduledWritesOnHostLoss(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("relay requires non-root identity")
	}
	relay, err := os.MkdirTemp("", "bdhost-journal.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(relay)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host, client := net.Pipe()
	f := new(baiduOwnedJournalFixture)
	active := new(atomic.Bool)
	active.Store(true)
	go serveBaiduHostJournal(ctx, host, "ownerApp", "/issued", f, active.Load)
	defer client.Close()
	journal := newBaiduHostJournalClient(ctx, client, "ownerApp", "/issued")
	const cb = "http://127.0.0.1:33303/baidu/owned"
	spy := baiduDirectoryFixtureTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("checking write capability must not contact Baidu")
		return nil, ErrProvider
	})
	if c, err := newBaiduRelayedHostJournalBrowser("ownerApp", "owned-key", cb, "/moved", relay, journal, active.Load, true, spy); c != nil || err == nil {
		t.Fatal("the host reviewed another folder")
	}
	manual, err := newBaiduRelayedHostJournalBrowser("ownerApp", "owned-key", cb, "/issued", relay, journal, active.Load, false, spy)
	if err != nil || !manual.baiduUploadReady() || manual.Status("owner").BaiduScheduleUpload {
		t.Fatalf("manual-only custody was not enforced: %v", err)
	}
	sync, err := newBaiduRelayedHostJournalBrowser("ownerApp", "owned-key", cb, "/issued", relay, journal, active.Load, true, spy)
	if err != nil || !sync.Status("owner").BaiduScheduleUpload {
		t.Fatalf("explicit scheduled custody was not discovered: %v", err)
	}
	if _, err := sync.BindBaiduScheduledUpload("owner", "/issued"); !errors.Is(err, ErrScope) {
		t.Fatal("custody alone is not consent")
	}
	session, done := context.WithCancel(ctx)
	defer done()
	reader, err := sync.reader("owned-token")
	if err != nil {
		t.Fatal(err)
	}
	sync.lease = &browserLease{owner: "owner", ctx: session, cancel: done, expires: time.Now().Add(time.Minute), reader: reader}
	if _, err := sync.BindBaiduScheduledUpload("owner", "/issued"); err != nil {
		t.Fatal(err)
	}
	host.Close()
	if got := sync.Status("owner"); !got.Connected || got.BaiduUpload || got.BaiduScheduleUpload {
		t.Fatalf("host loss should preserve read-only access, not writes: %+v", got)
	}
	if _, err := sync.BindBaiduScheduledUpload("owner", "/issued"); !errors.Is(err, ErrScope) {
		t.Fatal("scheduled write rebound after broker shutdown")
	}
}

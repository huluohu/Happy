//go:build linux || darwin

package cloudstorage

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBaiduHostJournalRetainsReceiptAcrossReattachment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pin, err := InitNewBaiduUploadJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	use := func(check func(*baiduHostJournalClient)) {
		t.Helper()
		f, err := openBaiduUploadFence(dir, pin.Identity, pin.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		defer f.(*pinnedBaiduFence).root.Close()
		host, client := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveBaiduHostJournal(ctx, host, "ownerApp", "/issued", f, func() bool { return true })
		}()
		defer func() {
			cancel()
			client.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("journal handler did not stop")
			}
		}()
		check(newBaiduHostJournalClient(ctx, client, "ownerApp", "/issued"))
	}
	digest := strings.Repeat("c", 64)
	use(func(c *baiduHostJournalClient) {
		if err := c.reserveBaidu("ownerApp", "/issued", "a.txt", digest, 4); err != nil {
			t.Fatal(err)
		}
	})
	use(func(c *baiduHostJournalClient) {
		if !c.priorExactBaidu("ownerApp", "/issued", "a.txt", digest, 4) ||
			!errors.Is(c.reserveBaidu("ownerApp", "/issued", "a.txt", digest, 4), ErrBaiduUploadReserved) {
			t.Fatal("reattachment lost the original durable reservation")
		}
	})
	if err := os.Rename(dir, dir+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, baiduFenceMarker), []byte(pin.Identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := openBaiduUploadFence(dir, pin.Identity, pin.Fingerprint); f != nil || err == nil {
		t.Fatal("replacement directory reused the original marker")
	}
}

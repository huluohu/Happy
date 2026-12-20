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

func TestBaiduHostJournalRetainsOpenTimedReceiptAndExactClosure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pin, err := InitNewBaiduUploadJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	open := func() *baiduHostJournalClient {
		f, err := openBaiduUploadFence(dir, pin.Identity, pin.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.(*pinnedBaiduFence).root.Close() })
		return ownedBaiduJournalTransport(t, f, "ownerApp", "/issued")
	}
	a := BaiduFileDigest{Name: "original.txt", SHA256: strings.Repeat("c", 64), Size: 8}
	origin := [32]byte{5}
	client := open()
	if err := client.reserveBaidu("ownerApp", "/issued", a.Name, a.SHA256, a.Size); err != nil {
		t.Fatal(err)
	}
	asHistory := func(c *baiduHostJournalClient) baiduTimedHistoryFence {
		h, ok := any(c).(baiduTimedHistoryFence)
		if !ok {
			t.Fatal("the host journal does not retain timed attempt evidence")
		}
		return h
	}
	h := asHistory(client)
	if !recordBaiduTimedAttempt(h, "ownerApp", "/issued", a, origin) {
		t.Fatal("original open attempt could not be durably recorded")
	}
	h = asHistory(open())
	if matched, ready, err := classifyBaiduTimedAttempt(h, "ownerApp", "/issued", a, origin); !matched || !ready || err != nil {
		t.Fatalf("the exact original attempt was not found after reattachment: %v", err)
	}
	key, _, ok := h.historySlot("ownerApp", "/issued", a)
	if !ok || h.historyCreate(key+".unreviewed", []byte("test")) ||
		h.historyCreate(key+".timed-settled", []byte("malformed closure")) ||
		h.historyCreate("../"+key+".timed-settled", []byte("invalid path")) {
		t.Fatal("unreviewed or malformed metadata reached the host")
	}
	if !settleBaiduTimedAttempt(h, "ownerApp", "/issued", a, origin) {
		t.Fatal("exact verified receipt could not close the original attempt")
	}
	h = asHistory(open())
	if matched, open, err := classifyBaiduTimedAttempt(h, "ownerApp", "/issued", a, origin); !matched || open || err != nil {
		t.Fatalf("verified closure was not preserved: %v", err)
	}
	if _, _, ok := h.historySlot("ownerApp", "/other", a); ok {
		t.Fatal("another directory acquired the original receipt")
	}
}

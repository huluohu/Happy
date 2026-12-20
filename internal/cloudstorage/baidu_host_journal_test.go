package cloudstorage

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type baiduOwnedJournalFixture struct {
	called int
	file   string
	hash   string
	size   int
}

func (*baiduOwnedJournalFixture) bound() bool { return true }

func (f *baiduOwnedJournalFixture) lookupPriorBaidu(app, folder, name, digest string, length int) baiduPriorAttempt {
	if app != "ownerApp" || folder != "/issued" {
		return baiduPriorUnavailable
	}
	if f.file != name {
		return baiduPriorAbsent
	}
	if f.hash == digest && f.size == length {
		return baiduPriorExact
	}
	return baiduPriorDifferent
}

func (f *baiduOwnedJournalFixture) priorExactBaidu(app, folder, name, digest string, length int) bool {
	return f.lookupPriorBaidu(app, folder, name, digest, length) == baiduPriorExact
}

func (f *baiduOwnedJournalFixture) reserveBaidu(app, folder, name, digest string, length int) error {
	f.called++
	if app != "ownerApp" || folder != "/issued" || f.file != "" {
		return ErrBaiduUploadReserved
	}
	f.file, f.hash, f.size = name, digest, length
	return nil
}

func TestBaiduHostJournalRetainsOriginalReservation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host, client := net.Pipe()
	done := make(chan struct{})
	f := new(baiduOwnedJournalFixture)
	var live atomic.Bool
	live.Store(true)
	go func() {
		defer close(done)
		serveBaiduHostJournal(ctx, host, "ownerApp", "/issued", f, live.Load)
	}()
	broker := newBaiduHostJournalClient(ctx, client, "ownerApp", "/issued")
	defer client.Close()
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if !broker.bound() || broker.lookupPriorBaidu("ownerApp", "/issued", "fixture.txt", a, 5) != baiduPriorAbsent {
		t.Fatal("original empty journal was not recognized")
	}
	if got := broker.lookupPriorBaidu("ownerApp", "/issued", strings.Repeat("&", 200), a, 5); got != baiduPriorAbsent {
		t.Fatal("escaping a valid maximum-length filename crossed the frame budget")
	}
	if !errors.Is(broker.reserveBaidu("ownerApp", "/other", "fixture.txt", a, 5), ErrBaiduUploadReserved) {
		t.Fatal("cross-folder write was accepted")
	}
	if err := broker.reserveBaidu("ownerApp", "/issued", "fixture.txt", a, 5); err != nil {
		t.Fatal(err)
	}
	if !broker.priorExactBaidu("ownerApp", "/issued", "fixture.txt", a, 5) ||
		broker.lookupPriorBaidu("ownerApp", "/issued", "fixture.txt", b, 5) != baiduPriorDifferent {
		t.Fatal("lost-receipt lookup did not distinguish exact and different bytes")
	}
	if !errors.Is(broker.reserveBaidu("ownerApp", "/issued", "fixture.txt", a, 5), ErrBaiduUploadReserved) {
		t.Fatal("duplicate reservation was accepted")
	}
	if got := broker.lookupPriorBaidu("ownerApp", "/issued", "fixture.txt", "", 0); got != baiduPriorDifferent {
		t.Fatal("name-only lookup claimed an exact digest or hid a pending reservation")
	}
	if got := broker.lookupPriorBaidu("ownerApp", "/issued", "unseen.txt", "", 0); got != baiduPriorAbsent {
		t.Fatal("name-only lookup could not establish definite absence")
	}
	if err := broker.reserveBaidu("ownerApp", "/issued", "unseen.txt", "", 0); !errors.Is(err, ErrBaiduUploadReserved) {
		t.Fatal("a name-only lookup authorized a write")
	}
	live.Store(false)
	if broker.bound() || broker.lookupPriorBaidu("ownerApp", "/issued", "fixture.txt", a, 5) != baiduPriorUnavailable ||
		!errors.Is(broker.reserveBaidu("ownerApp", "/issued", "not-written.txt", a, 5), ErrBaiduUploadReserved) {
		t.Fatal("retired host became new or writable")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("host custody did not shut down")
	}
	if f.called != 2 || f.file != "fixture.txt" {
		t.Fatal("unexpected host writes")
	}
}

func TestBaiduHostJournalRejectsUntrustedOrClosedTransport(t *testing.T) {
	for _, body := range []string{
		`{"v":1,"op":"bound","op":"reserve"}`,
		`{"v":1,"op":"bound","folder":"/others"}`,
		`{"v":1,"op":"reserve","name":"../other","sha":"` + strings.Repeat("a", 64) + `","size":8}`,
		`{"v":2,"op":"bound"}`,
		strings.Repeat(" ", baiduJournalWireLimit+1),
	} {
		host, client := net.Pipe()
		done := make(chan struct{})
		f := new(baiduOwnedJournalFixture)
		go func() {
			defer close(done)
			serveBaiduHostJournal(context.Background(), host, "ownerApp", "/issued", f, func() bool { return true })
		}()
		client.SetDeadline(time.Now().Add(time.Second))
		_ = writeBaiduEnrollmentFrame(client, []byte(body))
		if _, err := readBaiduEnrollmentFrame(client); err == nil {
			t.Fatal("invalid request received an accepted response")
		}
		client.Close()
		<-done
		if f.called != 0 {
			t.Fatal("invalid request reached the journal")
		}
	}
	host, client := net.Pipe()
	host.Close()
	broker := newBaiduHostJournalClient(context.Background(), client, "ownerApp", "/issued")
	if broker.bound() || broker.lookupPriorBaidu("ownerApp", "/issued", "a", strings.Repeat("a", 64), 1) != baiduPriorUnavailable {
		t.Fatal("broken transport appeared usable")
	}
	client.Close()
}

func ownedBaiduJournalTransport(t *testing.T, original baiduUploadFence, app, folder string) *baiduHostJournalClient {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	host, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveBaiduHostJournal(ctx, host, app, folder, original, func() bool { return true })
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("owned host journal did not stop")
		}
	})
	return newBaiduHostJournalClient(ctx, client, app, folder)
}

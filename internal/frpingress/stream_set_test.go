//go:build linux

package frpingress

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestStreamSetFencesLateAcquisitionWithoutClosingSibling(t *testing.T) {
	set, keys, err := newStreamSet(3)
	if err != nil {
		t.Fatal(err)
	}
	aKey, bKey, cKey := keys[0], keys[1], keys[2]
	ctx, deadline := context.WithTimeout(context.Background(), time.Second)
	defer deadline()
	makePair := func() (net.Conn, net.Conn) {
		left, right := net.Pipe()
		t.Cleanup(func() { left.Close(); right.Close() })
		return left, right
	}
	a, aClient := makePair()
	aWork, aTarget := makePair()
	late, lateClient := makePair()
	b, bClient := makePair()
	bWork, bTarget := makePair()
	noop := func() {}
	first := set.admit(ctx, aKey, a, noop)
	pending := set.admit(ctx, aKey, late, noop)
	sibling := set.admit(ctx, bKey, b, noop)
	if first == nil || pending == nil || sibling == nil ||
		!set.attach(ctx, first, aWork) || !set.attach(ctx, sibling, bWork) {
		t.Fatal("owned registrations rejected")
	}
	aClients := []net.Conn{aClient, aTarget, lateClient}
	for _, c := range aClients {
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if receipt, err := set.withdraw(cancelled, aKey); receipt || !errors.Is(err, ErrDrainUnconfirmed) {
		t.Fatalf("pending owner falsely drained: %+v %v", receipt, err)
	}
	for _, c := range aClients {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("A endpoint not closed: %v", err)
		}
	}
	if item := set.admit(ctx, aKey, late, noop); item != nil {
		t.Fatal("A admitted after withdrawal")
	}
	newWork, newTarget := makePair()
	if set.attach(ctx, pending, newWork) {
		t.Fatal("late A work attachment succeeded")
	}
	_ = newWork.Close() // caller still owns an unaccepted work endpoint
	if _, err := newTarget.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late A endpoint not closed: %v", err)
	}
	set.release(first)
	set.release(pending)
	receipt, err := set.withdraw(ctx, aKey)
	if err != nil || !receipt {
		t.Fatalf("finished A owners did not settle: %+v %v", receipt, err)
	}
	c, _ := makePair()
	third := set.admit(ctx, cKey, c, noop)
	if third == nil {
		t.Fatal("third approved service was fenced with A")
	}
	_ = c.Close()
	set.release(third)
	for _, pair := range [][2]net.Conn{{b, bClient}, {bWork, bTarget}} {
		for _, direction := range [][2]net.Conn{pair, {pair[1], pair[0]}} {
			for _, c := range direction {
				_ = c.SetDeadline(time.Now().Add(time.Second))
			}
			sent := make(chan error, 1)
			go func() {
				_, err := direction[0].Write([]byte{42})
				sent <- err
			}()
			buf := make([]byte, 1)
			if _, err := io.ReadFull(direction[1], buf); err != nil || buf[0] != 42 {
				t.Fatalf("original B endpoint cannot still exchange bytes: %v", err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = b.Close()
	_ = bWork.Close()
	set.release(sibling)
}

func TestStreamSetOnlyRecognizesBoundedControllerIssuedKeys(t *testing.T) {
	for _, n := range []int{0, maxStreamServices + 1} {
		if set, keys, err := newStreamSet(n); !errors.Is(err, ErrInvalidRoute) || set != nil || len(keys) != 0 {
			t.Fatalf("invalid roster size accepted: %d", n)
		}
	}
	set, keys, err := newStreamSet(maxStreamServices)
	if err != nil || len(keys) != maxStreamServices {
		t.Fatalf("bounded roster unavailable: %v", err)
	}
	seen := make(map[*streamKey]bool, len(keys))
	for _, key := range keys {
		if key == nil || seen[key] || set.fenced(key) {
			t.Fatal("approved roster has an invalid or duplicate key")
		}
		seen[key] = true
	}
	other, foreign, err := newStreamSet(1)
	if err != nil {
		t.Fatal(err)
	}
	front, peer := net.Pipe()
	defer front.Close()
	defer peer.Close()
	ctx := context.Background()
	for _, key := range []*streamKey{nil, {}, foreign[0]} {
		if set.admit(ctx, key, front, func() {}) != nil {
			t.Fatal("unknown key admitted")
		}
		if done, err := set.withdraw(ctx, key); done || !errors.Is(err, ErrInvalidRoute) {
			t.Fatalf("unknown key accepted: %t %v", done, err)
		}
	}
	c := other.admit(ctx, foreign[0], front, func() {})
	defer other.release(c)
	if c == nil || set.attach(ctx, c, peer) {
		t.Fatal("foreign owner handle not isolated")
	}
	if set.fenced(keys[0]) || set.fenced(keys[len(keys)-1]) {
		t.Fatal("unknown key affected an approved service")
	}
}

//go:build linux

package main

import (
	"os"
	"os/signal"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQDKReceiveSurvivesOwnedSignal(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil {
		t.Skip("nonroot QDK actor required")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	receiver, err := openQDKChannel(fds[0], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := openQDKChannel(fds[1], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, unix.SIGUSR1)
	defer signal.Stop(sig)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := unix.Gettid()
	tx := make(chan error, 1)
	const receipt = "one already-authorized fixture receipt"
	go func() {
		time.Sleep(35 * time.Millisecond)
		if err := unix.Tgkill(os.Getpid(), tid, unix.SIGUSR1); err != nil {
			tx <- err
			return
		}
		time.Sleep(35 * time.Millisecond)
		tx <- sender.send(receipt)
	}()
	got, readErr := receiver.receive(1000)
	if err := <-tx; err != nil {
		t.Fatal(err)
	}
	if readErr != nil || got != receipt {
		t.Fatalf("interrupted wait lost its one credential-checked receipt: %q, %v", got, readErr)
	}
}

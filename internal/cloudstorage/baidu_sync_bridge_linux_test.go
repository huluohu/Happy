//go:build linux

package cloudstorage

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOwnedBaiduSyncBridgeRetiresWithInheritedStdinStillOpen(t *testing.T) {
	// os.Pipe creates poll-aware descriptors. The Docker exec child instead
	// inherits a blocking pipe, which os.NewFile cannot wake on Close.
	var fd [2]int
	if err := unix.Pipe2(fd[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	in, writer := os.NewFile(uintptr(fd[0]), "inherited stdin"), os.NewFile(uintptr(fd[1]), "host writer")
	defer writer.Close()
	defer in.Close()
	output, downstream := io.Pipe()
	defer output.Close()
	defer downstream.Close()
	host, child := net.Pipe()
	defer host.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- bridgeBaiduContainerSync(ctx, child, in, downstream) }()
	if err := writeBaiduEnrollmentFrame(writer, []byte("owned init")); err != nil {
		t.Fatal(err)
	}
	host.SetDeadline(time.Now().Add(time.Second))
	if _, err := readBaiduEnrollmentFrame(host); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(host, baiduSyncJournalReady); err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, len(baiduSyncJournalReady))
	if _, err := io.ReadFull(output, ack); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte{'b'}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(host, ack[:1]); err != nil || ack[0] != 'b' {
		t.Fatal("expected framed journal reply on inherited pipe")
	}
	time.Sleep(30 * time.Millisecond)
	host.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(350 * time.Millisecond):
		writer.Close()
		<-done
		t.Fatal("retired bridge remained blocked on inherited stdin")
	}
}

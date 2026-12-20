package cloudstorage

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestOwnedBaiduSyncBridgeRepliesWithoutTunnelingFailedSetup(t *testing.T) {
	for _, accept := range []bool{false, true} {
		host, container := net.Pipe()
		input, upstream := io.Pipe()
		output, downstream := io.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		done := make(chan error, 1)
		go func() {
			defer downstream.Close()
			done <- bridgeBaiduContainerSync(ctx, container, input, downstream)
		}()
		const request = "owned first frame"
		if err := writeBaiduEnrollmentFrame(upstream, []byte(request)); err != nil {
			t.Fatal(err)
		}
		_ = host.SetDeadline(time.Now().Add(time.Second))
		if b, err := readBaiduEnrollmentFrame(host); err != nil || string(b) != request {
			t.Fatalf("initial bounded frame not sent: %v", err)
		}
		if !accept {
			host.Write(bytes.Repeat([]byte("x"), len(baiduSyncJournalReady)))
			if out, err := io.ReadAll(output); err != nil || len(out) != 0 {
				t.Fatal("unadmitted connection touched helper output")
			}
			if err := <-done; err == nil {
				t.Fatal("invalid journal handshake accepted")
			}
		} else {
			if _, err := io.WriteString(host, baiduSyncJournalReady); err != nil {
				t.Fatal(err)
			}
			ack := make([]byte, len(baiduSyncJournalReady))
			if _, err := io.ReadFull(output, ack); err != nil || string(ack) != baiduSyncJournalReady {
				t.Fatal("approved handshake was not forwarded")
			}
			if _, err := io.WriteString(host, "probe"); err != nil {
				t.Fatal(err)
			}
			msg := make([]byte, len("probe"))
			if _, err := io.ReadFull(output, msg); err != nil || string(msg) != "probe" {
				t.Fatal("request not forwarded")
			}
			if _, err := io.WriteString(upstream, "b"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(host, msg[:1]); err != nil || msg[0] != 'b' {
				t.Fatal("journal response not forwarded")
			}
			host.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		upstream.Close()
		output.Close()
		host.Close()
	}
}

package cloudstorage

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOwnedBaiduSyncEnrollmentKeepsOnlyReviewedHostChannel(t *testing.T) {
	for _, version := range []byte{'1', '2'} {
		raw := bytes.Replace(ownedBaiduEnrollmentWire(t), []byte(`"version":1`), []byte{'"', 'v', 'e', 'r', 's', 'i', 'o', 'n', '"', ':', version}, 1)
		ctx, stop := context.WithCancel(t.Context())
		host, app := net.Pipe()
		host.SetDeadline(time.Now().Add(time.Second))
		var enrolled func()
		var journal *baiduHostJournalClient
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveBaiduSyncEnrollmentPipe(ctx, app, func(ctx context.Context, ticket string, p BaiduManagedReadOnlyMaterial, j *baiduHostJournalClient, retire func()) bool {
				if version != '2' || ticket != strings.Repeat("A", 43) || p.ClientID != "owned-fixture" || p.Folder != "/approved" || !j.bound() {
					t.Error("wrong write material reached the admitted component")
					return false
				}
				journal, enrolled = j, retire
				return true
			})
		}()
		if err := writeBaiduEnrollmentFrame(host, raw); err != nil {
			t.Fatal(err)
		}
		if version == '1' {
			if b, err := io.ReadAll(host); err != nil || len(b) != 0 {
				t.Fatal("read-only material acquired a write channel")
			}
			<-done
			stop()
			host.Close()
			continue
		}
		ack := make([]byte, len(baiduSyncJournalReady))
		if _, err := io.ReadFull(host, ack); err != nil || string(ack) != baiduSyncJournalReady {
			t.Fatalf("host never got the mode-specific handoff: %v", err)
		}
		f := new(baiduOwnedJournalFixture)
		go serveBaiduHostJournal(ctx, host, "owned-fixture", "/approved", f, func() bool { return true })
		<-done
		if enrolled == nil || journal == nil || !journal.bound() {
			t.Fatal("the accepted journal channel was not retained")
		}
		enrolled()
		enrolled()
		if journal.bound() {
			t.Fatal("retired journal remained active")
		}
		stop()
		host.Close()
	}
}

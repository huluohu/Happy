package cloudstorage

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

const baiduSyncJournalReady = "journal-ready\n"

// BaiduContainerSyncStage transfers qualified staged material and its retirement hook to the pending owner choice.
type BaiduContainerSyncStage func(context.Context, string, string, *BrowserConnection, func()) bool

type baiduSyncEnrollmentStage func(context.Context, string, BaiduManagedReadOnlyMaterial, *baiduHostJournalClient, func()) bool

// serveBaiduSyncEnrollmentPipe is only called for an admitted local write
// endpoint. Success transfers the transport to the pending owner choice;
// rejection, owner retirement, or parent runtime stop closes this channel.
func serveBaiduSyncEnrollmentPipe(parent context.Context, c net.Conn, stage baiduSyncEnrollmentStage) {
	stop := context.AfterFunc(parent, func() { _ = c.Close() })
	var retired sync.Once
	retire := func() {
		retired.Do(func() {
			stop()
			_ = c.Close()
		})
	}
	retained := false
	defer func() {
		if !retained {
			retire()
		}
	}()
	setup, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	until, _ := setup.Deadline()
	if stage == nil || setup.Err() != nil || c.SetDeadline(until) != nil {
		return
	}
	raw, err := readBaiduEnrollmentFrame(c)
	if err != nil {
		return
	}
	defer clear(raw)
	ticket, material, ok := decodeBaiduEnrollment(raw, 2)
	if !ok || setup.Err() != nil {
		return
	}
	// The host starts servicing bounded journal requests at this point.
	// This acknowledgment does not mean the owner selected this material.
	if n, err := io.WriteString(c, baiduSyncJournalReady); n != len(baiduSyncJournalReady) || err != nil {
		return
	}
	journal := newBaiduHostJournalClient(parent, c, material.ClientID, material.Folder)
	retained = stage(setup, ticket, material, journal, retire)
}

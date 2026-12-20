//go:build linux

package cloudstorage

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOwnedBaiduHostJournalProcessUsesOnlyOriginalPrivateJournal(t *testing.T) {
	if baiduVolatileContainerFilesystem() {
		t.Skip("host process test requires the host")
	}
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pin, err := InitNewBaiduUploadJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, identity := range []string{strings.Repeat("f", 64), pin.Identity} {
		input, tx := io.Pipe()
		rx, output := io.Pipe()
		done := make(chan error, 1)
		go func() {
			defer output.Close()
			done <- ServeBaiduHostJournalProcess(t.Context(), input, output)
		}()
		header, _ := json.Marshal(map[string]any{"version": 1, "directory": dir, "identity": identity,
			"fingerprint": pin.Fingerprint, "app": "owned-app", "folder": "/owned"})
		if err := writeBaiduEnrollmentFrame(tx, header); err != nil {
			t.Fatal(err)
		}
		if identity == pin.Identity {
			ack := make([]byte, len(baiduHostJournalBoundHeader))
			if _, err := io.ReadFull(rx, ack); err != nil || string(ack) != baiduHostJournalBoundHeader {
				t.Fatalf("original journal was not admitted: %v", err)
			}
			if err := writeBaiduEnrollmentFrame(tx, []byte(`{"v":1,"op":"reserve","name":"proof.txt","sha":"`+strings.Repeat("a", 64)+`","size":4}`)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(rx, ack[:1]); err != nil || ack[0] != 'r' {
				t.Fatalf("host did not durably reserve: %v", err)
			}
		} else if b, err := io.ReadAll(rx); err != nil || len(b) != 0 {
			t.Fatal("wrong journal pin got a broker response")
		}
		tx.Close()
		rx.Close()
		select {
		case err := <-done:
			if (err == nil) != (identity == pin.Identity) {
				t.Fatalf("unexpected process result for this custody: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("process did not stop on input EOF")
		}
	}
}

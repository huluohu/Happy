package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

type failedEnrollmentOutput struct{ calls int }

func (w *failedEnrollmentOutput) Write([]byte) (int, error) { w.calls++; return 0, io.ErrClosedPipe }

func TestMountedFolderRegistrationReceiptCLI(t *testing.T) {
	pin := strings.Repeat("1a", 32)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if err := writeFolderEnrollmentResult(enc, false, pin); err != nil || out.String() != "{\"status\":\"enrolled\"}\n" {
		t.Fatalf("legacy response changed: %v %q", err, out.String())
	}
	out.Reset()
	if err := writeFolderEnrollmentResult(enc, true, pin); err != nil || out.String() != "{\"status\":\"enrolled\",\"registrationSHA256\":\""+pin+"\"}\n" {
		t.Fatalf("bad receipt: %v %q", err, out.String())
	}
	out.Reset()
	if err := writeFolderEnrollmentResult(enc, true, ""); err == nil || out.Len() != 0 {
		t.Fatal("missing receipt accepted")
	}
	if err := writeFolderEnrollmentResult(enc, true, strings.Repeat("z", 64)); err == nil || out.Len() != 0 {
		t.Fatal("non-digest data exposed")
	}
	failed := new(failedEnrollmentOutput)
	if err := writeFolderEnrollmentResult(json.NewEncoder(failed), true, pin); err == nil || failed.calls != 1 {
		t.Fatal("output failure ignored or replayed")
	}
}

func TestMountedFolderRegistrationReceiptUsage(t *testing.T) {
	base := []string{"--data=/fixture", "--owner-input=/owner", "--registration-receipt=sha256"}
	for _, opts := range [][]string{
		nil,
		{"--media-root=/media"},
		{"--media-profile=mounted-media-v1"},
		{"--media-root=/media", "--media-profile=mounted-media-v1", "--registration-receipt=sha256"},
	} {
		if err := runFolderEnroll(t.Context(), append(base, opts...), io.Discard); err == nil || err.Error() != "folders_enrollment_usage" {
			t.Fatalf("invalid flags reached terminal: %v", err)
		}
	}
}

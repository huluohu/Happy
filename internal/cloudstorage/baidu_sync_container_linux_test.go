//go:build linux

package cloudstorage

import (
	"errors"
	"io"
	"testing"
)

type refusedBaiduInput struct{ t *testing.T }

func (r refusedBaiduInput) Read([]byte) (int, error) {
	r.t.Fatal("unqualified container read private input")
	return 0, io.EOF
}

func (refusedBaiduInput) Close() error { return nil }

func TestOwnedBaiduSyncContainerRefusesUnqualifiedRuntime(t *testing.T) {
	if baiduVolatileContainerFilesystem() {
		t.Skip("this is a qualified runtime")
	}
	if err := SubmitBaiduContainerSyncEnrollment(t.Context(), refusedBaiduInput{t}, io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unqualified runtime unexpectedly admitted sync input: %v", err)
	}
	if closeSocket, err := StartBaiduContainerSyncEnrollment(t.Context(), nil); closeSocket != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unqualified runtime unexpectedly exposed a socket: %v", err)
	}
}

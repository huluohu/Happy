package filebrowser

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// This pure internal test uses no fixture imports. Fake-driven Store tests stay
// in filebrowser_test, so the production package has no fixture import cycle.
func TestTransferDeadlineBounds(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                    string
		stage, request, session time.Time
		want                    time.Time
	}{
		{"total", time.Time{}, time.Time{}, time.Time{}, now.Add(120 * time.Second)},
		{"stage", now.Add(20 * time.Second), time.Time{}, time.Time{}, now.Add(20 * time.Second)},
		{"request", now.Add(60 * time.Second), now.Add(10 * time.Second), now.Add(30 * time.Second), now.Add(10 * time.Second)},
		{"session", now.Add(60 * time.Second), now.Add(30 * time.Second), now.Add(time.Second), now.Add(time.Second)},
		{"cannot_extend", now.Add(600 * time.Second), now.Add(time.Hour), now.Add(time.Hour), now.Add(120 * time.Second)},
		{"already_expired", now.Add(-time.Second), time.Time{}, time.Time{}, now.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := transferDeadline(now, tc.stage, tc.request, tc.session); !got.Equal(tc.want) {
				t.Fatalf("deadline %s want %s", got, tc.want)
			}
		})
	}
}

// A canceled read can return bytes. They are not live progress and must
// not revive either the transfer's idle budget or its absolute deadline.
func TestVerifyPayloadDoesNotCountCanceledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &cancelingBlobReader{Reader: bytes.NewReader([]byte{42}), cancel: cancel}
	progress := 0
	if err := verifyPayload(ctx, r, Item{Bytes: 1}, nil, func() { progress++ }); !errors.Is(err, context.Canceled) || progress != 0 {
		t.Fatalf("canceled read: error %v, renewed %d times", err, progress)
	}
}

type cancelingBlobReader struct {
	*bytes.Reader
	cancel context.CancelFunc
}

func (r *cancelingBlobReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel()
	return n, err
}

func (*cancelingBlobReader) Verify() error { return nil }
func (*cancelingBlobReader) Close() error  { return nil }

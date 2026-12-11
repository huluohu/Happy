package ftpservice

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"golang.org/x/net/webdav"
)

type ownedGrantReadFile struct {
	webdav.File
	reader    *bytes.Reader
	afterRead func()
}

func (f ownedGrantReadFile) Read(p []byte) (int, error) {
	n, err := f.reader.Read(p)
	if n > 0 && f.afterRead != nil {
		f.afterRead()
	}
	return n, err
}

func (f ownedGrantReadFile) Seek(offset int64, whence int) (int64, error) {
	return f.reader.Seek(offset, whence)
}

func TestFTPSReadDoesNotHandOffBytesAfterGrantRetirement(t *testing.T) {
	const ownedBytes = "authorized fixture"
	for _, at := range []bool{false, true} {
		name := "Read"
		if at {
			name = "ReadAt"
		}
		t.Run(name, func(t *testing.T) {
			for _, revoke := range []bool{false, true} {
				ctx, cancel := context.WithCancel(t.Context())
				authority := &testAccess{ctx: ctx, cancel: cancel, subject: "owned-fixture"}
				var afterRead func()
				if revoke {
					afterRead = cancel
				}
				f := &privateFile{
					fs:   &privateFS{service: &Service{ctx: t.Context()}, access: authority, ctx: t.Context()},
					tx:   &transaction{ctx: t.Context()},
					file: ownedGrantReadFile{reader: bytes.NewReader([]byte(ownedBytes)), afterRead: afterRead},
				}
				buf := make([]byte, len(ownedBytes))
				var n int
				var err error
				if at {
					n, err = f.ReadAt(buf, 0)
				} else {
					n, err = f.Read(buf)
				}
				cancel()
				if revoke {
					if n != 0 || !errors.Is(err, context.Canceled) || !bytes.Equal(buf, make([]byte, len(buf))) {
						t.Fatalf("retired business authority handed off read results: n=%d err=%v", n, err)
					}
				} else if n != len(ownedBytes) || (err != nil && !errors.Is(err, io.EOF)) || string(buf) != ownedBytes {
					t.Fatalf("current business authority lost its normal read: n=%d err=%v", n, err)
				}
			}
		})
	}
}

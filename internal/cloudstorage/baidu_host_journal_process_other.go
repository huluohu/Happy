//go:build !linux

package cloudstorage

import (
	"context"
	"io"
)

func ServeBaiduHostJournalProcess(context.Context, io.ReadCloser, io.Writer) error {
	return ErrUnsupported
}

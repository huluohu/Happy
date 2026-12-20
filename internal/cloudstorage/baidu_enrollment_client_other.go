//go:build !linux

package cloudstorage

import (
	"context"
	"io"
)

func SubmitBaiduContainerEnrollment(context.Context, io.Reader, io.Writer) error {
	return ErrUnsupported
}
func SubmitBaiduContainerCallback(context.Context, string, io.Reader, io.Writer) error {
	return ErrUnsupported
}

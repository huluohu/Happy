//go:build !linux || !amd64

package localai

import "context"

type asset struct{}

func openAsset(context.Context, string, string, bool, int64) (*asset, error) {
	return nil, ErrUnavailable
}
func (*asset) check(context.Context) error                     { return ErrUnavailable }
func (*asset) close()                                          {}
func (*Runner) invoke(context.Context, string) ([]byte, error) { return nil, ErrUnavailable }

//go:build !linux || (!amd64 && !arm64)

package cloudstorage

func quarkOwnedProcessRunner(QuarkOwnedProcessSpec) (QuarkOwnedRunner, error) {
	return nil, ErrUnsupported
}

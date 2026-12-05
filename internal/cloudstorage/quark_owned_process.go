package cloudstorage

import (
	"os"
	"path/filepath"
)

// QuarkOwnedProcessSpec pins an independently trusted static executable
// implementing the owned two-value protocol, not a vendor CLI. The operator
// configuration deliberately has no path that accepts this spec.
type QuarkOwnedProcessSpec struct {
	Executable string
	SHA256     [32]byte
	// Optional, independently pinned owned supervisor enters the stage
	// restrictions before executing the sealed reader descriptor. Runtime
	// configuration cannot select either image.
	Supervisor       string
	SupervisorSHA256 [32]byte
	// FileNames bind the reviewed IDs to exact leaf names when using
	// descriptor-only supervision. They are never passed as arguments.
	FileNames map[string]string
}

// NewQuarkOwnedProcessReadBrowser is an explicit isolated test profile. It
// never configures a real account, service endpoint or write operation.
func NewQuarkOwnedProcessReadBrowser(folder, label, scratch string, digests map[string][32]byte, spec QuarkOwnedProcessSpec) (*QuarkOwnedBrowser, error) {
	if (spec.Supervisor == "") != (spec.SupervisorSHA256 == ([32]byte{})) {
		return nil, ErrInvalid
	}
	if spec.Supervisor != "" && (!filepath.IsAbs(spec.Supervisor) || filepath.Clean(spec.Supervisor) != spec.Supervisor || spec.Supervisor == spec.Executable) {
		return nil, ErrInvalid
	}
	if !filepath.IsAbs(spec.Executable) || filepath.Clean(spec.Executable) != spec.Executable || spec.SHA256 == ([32]byte{}) ||
		!filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch {
		return nil, ErrInvalid
	}
	if spec.Supervisor != "" {
		if len(spec.FileNames) != len(digests) {
			return nil, ErrScope
		}
		known := make(map[string]string, len(digests))
		for id := range digests {
			name, ok := spec.FileNames[id]
			if !ok || !reference115ValidName(name) {
				return nil, ErrScope
			}
			known[id] = name
		}
		spec.FileNames = known
	} else if len(spec.FileNames) != 0 {
		return nil, ErrScope
	}
	st, err := os.Lstat(scratch)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, ErrScope
	}
	run, e := quarkOwnedProcessRunner(spec)
	if e != nil {
		return nil, e
	}
	return NewQuarkOwnedBrowser(folder, label, scratch, digests, run)
}

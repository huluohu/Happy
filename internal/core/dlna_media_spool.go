package core

import (
	"os"

	"happy.local/happy/internal/dlnaservice"
)

type dlnaSpoolIdentity struct{ device, inode, mount uint64 }
type dlnaPreparedCopy struct {
	snapshot *dlnaservice.DiskSnapshot
	mount    dlnaSpoolIdentity
}
type dlnaMountedSpool interface {
	identity() dlnaSpoolIdentity
	sharesAppDevice() bool
	requireRoom(copyBytes uint64) error
	openAnonymous() (*os.File, error)
	close()
}

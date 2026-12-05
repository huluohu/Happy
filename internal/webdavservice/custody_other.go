//go:build !linux

package webdavservice

import "os"

// Other platforms require reviewed native custody/ACL adapters before admission.
func privateDescriptor(*os.File, bool) bool { return false }

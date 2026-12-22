//go:build !unix

package firstrun

import "os"

// ticketPrivate cannot check link count or owner on this platform.
func ticketPrivate(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600
}

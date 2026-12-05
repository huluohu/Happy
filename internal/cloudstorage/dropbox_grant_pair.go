package cloudstorage

import (
	"crypto/subtle"
	"regexp"
	"time"
)

const dropboxWriteScope = "files.content.write"

var dropboxUserAccount = regexp.MustCompile(`^dbid:[A-Za-z0-9_-]{1,240}$`)

// The app and account in each grant must come from a verified exact Dropbox
// code exchange, not from UI arguments, callbacks, or account display names.
type dropboxAccountGrant struct {
	token, account, app, permission string
	expires                         time.Time
}

func (dropboxAccountGrant) String() string     { return "[Dropbox grant redacted]" }
func (g dropboxAccountGrant) GoString() string { return g.String() }

func validDropboxWritePair(read, write dropboxAccountGrant, now time.Time) bool {
	return !now.IsZero() && now.Before(read.expires) && now.Before(write.expires) &&
		read.permission == dropboxScopes && write.permission == dropboxWriteScope &&
		providerID.MatchString(read.app) && read.app == write.app &&
		dropboxUserAccount.MatchString(read.account) && read.account == write.account &&
		len(read.token) <= 16384 && len(write.token) <= 16384 && bearer.MatchString(read.token) && bearer.MatchString(write.token) &&
		subtle.ConstantTimeCompare([]byte(read.token), []byte(write.token)) != 1
}

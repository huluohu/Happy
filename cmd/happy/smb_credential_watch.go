package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"time"

	"happy.local/happy/internal/core"
)

const smbCredentialWatchInterval = 500 * time.Millisecond

// Only the startup-admitted credentials are valid. Re-reading a file can
// revoke the listener, not add a user or upgrade permissions. A fresh
// process is required to apply a changed private SMB profile or credentials.
type smbCredentialWatch struct {
	key         [32]byte
	files       map[string][32]byte
	conflicting bool
}

func newSMBCredentialWatch() *smbCredentialWatch {
	w := &smbCredentialWatch{files: make(map[string][32]byte)}
	_, _ = rand.Read(w.key[:]) // crypto/rand.Read fills the key or terminates
	return w
}

func (w *smbCredentialWatch) fingerprint(user, password string) (result [32]byte) {
	mac := hmac.New(sha256.New, w.key[:])
	_, _ = io.WriteString(mac, user)
	_, _ = mac.Write([]byte{0})
	_, _ = io.WriteString(mac, password)
	mac.Sum(result[:0])
	return result
}

func (w *smbCredentialWatch) remember(path, user, password string) {
	next := w.fingerprint(user, password)
	if admitted, ok := w.files[path]; ok {
		// Reusing the same custody across shares must not replace the
		// first admission. Conflicting observations invalidate the setup.
		if subtle.ConstantTimeCompare(admitted[:], next[:]) != 1 {
			w.conflicting = true
		}
		return
	}
	w.files[path] = next
}

func (w *smbCredentialWatch) current(ctx context.Context) bool {
	if w.conflicting {
		return false
	}
	for path, want := range w.files {
		if ctx.Err() != nil {
			return false
		}
		user, password, err := core.ReadSMBLocalReader(path)
		got := w.fingerprint(user, password)
		if err != nil || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
			return false
		}
	}
	return ctx.Err() == nil
}

func (w *smbCredentialWatch) run(ctx context.Context, r *localSMBRuntime) {
	defer clear(w.key[:])
	ticker := time.NewTicker(smbCredentialWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !w.current(ctx) {
				if ctx.Err() != nil {
					return // process shutdown is not credential revocation
				}
				// Removing the account from the SMB library only denies future
				// logins. Close the dedicated listener and all its established
				// connections, independently of the HTTPS management process.
				r.credentialsRevoked.Store(true)
				r.shutdown()
				return
			}
		}
	}
}

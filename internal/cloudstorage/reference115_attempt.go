package cloudstorage

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// The owned reference format is independent of any provider's operation IDs.
type reference115Attempt struct {
	ID     string `json:"id"`
	Folder string `json:"folder"`
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Digest string `json:"sha256"`
}

var Err115AttemptReserved = errors.New("this destination name has a prior write or its journal is unavailable")

type reference115AttemptJournal interface {
	current() bool
	reserve(reference115Attempt) error
	find(folder, name string) (reference115Attempt, error)
}

func reference115ValidName(s string) bool {
	return safeName(s) && len(s) <= 255 && strings.TrimSpace(s) == s && s != "." && s != ".." && !strings.ContainsAny(s, "/\\")
}
func (a reference115Attempt) valid() bool {
	return len(a.ID) == 32 && reference115CanonicalHex(a.ID) && providerID.MatchString(a.Folder) &&
		reference115ValidName(a.Name) && a.Size >= 1 && a.Size <= maxBinary && len(a.Digest) == 64 && reference115CanonicalHex(a.Digest)
}
func reference115CanonicalHex(s string) bool {
	_, e := hex.DecodeString(s)
	return e == nil && strings.ToLower(s) == s
}
func newReference115Attempt(folder, name string, body []byte) (reference115Attempt, error) {
	var id [16]byte
	if _, e := rand.Read(id[:]); e != nil {
		return reference115Attempt{}, ErrProvider
	}
	sum := sha256.Sum256(body)
	out := reference115Attempt{hex.EncodeToString(id[:]), folder, name, len(body), hex.EncodeToString(sum[:])}
	if !out.valid() {
		return reference115Attempt{}, ErrInvalid
	}
	return out, nil
}

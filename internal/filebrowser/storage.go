package filebrowser

import "io"

type BlobID string
type BlobReader interface {
	io.Reader
	io.Seeker
	io.Closer
	Verify() error
}

// BlobWriter.Sync syncs file data. First Close checks custody, closes, then syncs
// the directory. Close is one-shot/idempotent and caches its original outcome,
// including failure; the writer is unusable afterward. Verify requires a live
// writer and precedes Close. Only successful Sync and Close permit stage ready.
type BlobWriter interface {
	io.Writer
	Sync() error
	Close() error
	Verify() error
}

// ImageIdentity distinguishes absence from existing empty or invalid bytes.
// Absent is exactly Present=false and zero SHA256; its Image.Raw must be nil.
type ImageIdentity struct {
	Present bool
	SHA256  [32]byte
}
type Image struct {
	Identity ImageIdentity
	Raw      []byte
}

// Kind is "file" for checked ordinary entries. Native scans reject unsafe types,
// but retain unexpected regular entries for the inspection layer to reject.
type Entry struct {
	Name  string
	Bytes int64
	Kind  string
}
type Inventory struct {
	Entries      []Entry
	PayloadBytes int64
}

// MayHavePublished is true after a final name became visible, including durable
// success. An error with this flag preserves evidence and never proves absence.
type CommitResult struct {
	Durable          bool
	MayHavePublished bool
}

// Adapter Close need not join paused/in-flight work. Store/caller owns cancel
// and join before adapter Close; entered filesystem operations are not promised
// to be cancellable. BlobReader.Close still releases its descriptor afterward.
type ReadStorage interface {
	Load() (Image, error)
	OpenBlob(BlobID) (BlobReader, error)
	Scan() (Inventory, error)
	Close() error
}

// A directory-created absent handle has one first-commit attempt, consumed at
// Commit entry even for invalid arguments before first_create. Reopening never
// restores that capability; no pre-creation failure implies filesystem effects.
type Storage interface {
	ReadStorage
	Commit(previous ImageIdentity, next []byte) (CommitResult, error)
	CreateBlob(BlobID) (BlobWriter, error)
	RemoveBlob(BlobID) error // checked unlink + directory sync; never quota release
}

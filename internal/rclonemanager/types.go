// Package rclonemanager is a private, local-only component boundary. It is not
// an HTTP handler or an authorization service. A trusted core adapter must bind
// Authority to its existing owner/session/version/expiry approval and journal.
package rclonemanager

import (
	"context"
	"errors"
	"time"
)

const revisionSchema = 2

const Binary = "/usr/bin/rclone"
const MaxFileBytes int64 = 16 << 20
const MaxResourceBytes int64 = 64 << 20

// Physical framing allowance for bounded rclone crypt blocks, distinct from uploads.
const MaxStoredFileBytes int64 = MaxFileBytes + (64 << 10)
const MaxStoredResourceBytes int64 = MaxResourceBytes + (MaxItems * (64 << 10))
const MaxItems = 256
const MaxJobs = 128

var ErrClosed = errors.New("rclone_closed")
var ErrBusy = errors.New("rclone_busy")
var ErrInvalid = errors.New("rclone_invalid")
var ErrAuthority = errors.New("rclone_authority")
var ErrConflict = errors.New("rclone_conflict")
var ErrUnavailable = errors.New("rclone_unavailable")
var ErrUnknown = errors.New("rclone_unknown")

// Authority MUST check the captured live principal's owner ACL/session/version,
// exact plan digest, expiry and operation approval. Binding is not a credential.
// It is called before preview, immediately before dispatch and during execution.
// An implementation that merely accepts a nonempty string is NOT sufficient.
// Context must return on session revocation. Never reuse a management session
// as a backend credential. This package deliberately provides no default.
type Authority interface {
	Check(context.Context, string, string) error
	Context() context.Context
}

// Journal bridges the existing core job/audit/idempotency boundary. Claim must
// durably reserve Key and exact Plan.Digest before returning; Complete records
// the terminal observation. Any error is uncertain and fences dispatch. There
// is deliberately no default adapter, HTTP route or permissive implementation.
// The private companion journal adds crash recovery, not replacement authority.
type Journal interface {
	Claim(context.Context, Receipt) error
	Complete(context.Context, Receipt) error
}

// Credentials returns short-lived material from application custody, never a
// session cookie. Only the exact CryptCredential reference in the plan is read.
// Passwords are sent to rclone obscure via stdin, not arguments or log records.
type Credentials interface {
	CryptPassword(context.Context, string) ([]byte, error)
}

// Options.Root is an application-owned private custody directory, NOT a request
// path. Open requires mode0700, no symlink ancestors and exclusive process lock.
// Only resources minted inside it can ever enter component arguments.
type Options struct {
	Root         string
	BinarySHA256 string
	// BinaryPath is selected once by trusted startup configuration, never a request.
	// Empty uses the fixed default. It must match a provisioned release/source hash.
	BinaryPath string
	// Explicit operator-provisioned source qualification; SHA matching alone is not provenance.
	BinaryProvenance string
	Authority        Authority
	Journal          Journal
	Credentials      Credentials
	Timeout          time.Duration
}
type Operation string

const (
	Copy  Operation = "copy"
	Sync  Operation = "sync"
	Check Operation = "check"
	List  Operation = "list"
)

type ResourceRef struct {
	ID              string `json:"id"`
	CryptCredential string `json:"cryptCredential,omitempty"`
}
type Filter struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}
type Request struct {
	Operation      Operation   `json:"operation"`
	Source         ResourceRef `json:"source"`
	Destination    ResourceRef `json:"destination"`
	Filter         Filter      `json:"filter"`
	AllowDelete    bool        `json:"allowDelete"`
	BytesPerSecond int64       `json:"bytesPerSecond,omitempty"`
}
type Plan struct {
	RevisionSchema      int       `json:"revisionSchema"`
	ID                  string    `json:"id"`
	Digest              string    `json:"digest"`
	Request             Request   `json:"request"`
	SourceRevision      string    `json:"sourceRevision"`
	DestinationRevision string    `json:"destinationRevision"`
	ExpiresAt           time.Time `json:"expiresAt"`
	DryRun              bool      `json:"dryRun"`
}
type Approval struct {
	Digest  string
	Binding string
}
type Handle struct {
	JobID string `json:"jobId"`
}
type Progress struct {
	JobID     string `json:"jobId"`
	Status    string `json:"status"`
	Bytes     int64  `json:"bytes"`
	Transfers int64  `json:"transfers"`
	Checks    int64  `json:"checks"`
	Errors    int64  `json:"errors"`
	Events    int64  `json:"events"`
}
type Item struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	IsDir bool   `json:"isDir"`
}
type Receipt struct {
	JobID          string    `json:"jobId"`
	Key            string    `json:"key"`
	Plan           Plan      `json:"plan"`
	Status         string    `json:"status"`
	ExitCode       int       `json:"exitCode"`
	ResultVerified bool      `json:"resultVerified"`
	Progress       Progress  `json:"progress"`
	Items          []Item    `json:"items,omitempty"`
	RecordedAt     time.Time `json:"recordedAt"`
}
type Reconciliation struct {
	JobID             string `json:"jobId"`
	OriginalStatus    string `json:"originalStatus"`
	Matches           bool   `json:"matches"`
	ObservationStatus string `json:"observationStatus"`
	ExitCode          int    `json:"exitCode"`
	ObservationOnly   bool   `json:"observationOnly"`
}
type Capabilities struct {
	Version             string   `json:"version"`
	SHA256              string   `json:"sha256"`
	Backends            []string `json:"backends"`
	MountAvailable      bool     `json:"mountAvailable"`
	MountBlockedReason  string   `json:"mountBlockedReason"`
	RemoteBlockedReason string   `json:"remoteBlockedReason"`
	ProductionQualified bool     `json:"productionQualified"`
}

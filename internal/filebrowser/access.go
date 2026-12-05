package filebrowser

import (
	"context"
	"net/http"
)

// Access is captured owner authority with a live, revocable admission check.
// No caller holds a store mutex while calling Check or AdmitMutation. The
// callback is memory-only, never calls Access recursively, and uses gateway ->
// store lock order. Close cancels/unregisters without waiting for file workers.
type Access interface {
	OwnerID() string
	IdentityEpoch() string
	IdentityVersion() uint64
	SessionBinding() string
	Context() context.Context
	Check() error
	AdmitMutation(func() error) error
	Close()
}
type AccessProvider func(*http.Request) (Access, error)

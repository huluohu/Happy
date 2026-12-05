// Package mcpstdio implements the local, read-only MCP stdio boundary.
package mcpstdio

import (
	"context"
	"errors"
	"io"
	"time"
)

const ProtocolVersion = "2026-07-28"

type Service struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
	Runtime string `json:"runtime"`
}
type ReadResult struct {
	ConfigVersion uint64    `json:"configVersion"`
	Services      []Service `json:"services"`
	EvidenceAt    time.Time `json:"evidenceAt"`
}
type ReaderFunc func(context.Context) (ReadResult, error)

// DeadlineWriter must honor deadlines and Close must unblock pending writes.
type DeadlineWriter interface {
	io.WriteCloser
	SetWriteDeadline(time.Time) error
}

var errUnavailable = errors.New("mcp_unavailable")

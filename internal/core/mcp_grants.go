package core

import (
	"fmt"
	"io"
	"sync"
	"time"
)

const mcpGrantCreateOperation = "mcp.grant.create"
const mcpGrantRevokeOperation = "mcp.grant.revoke"
const mcpGrantAuditSchema = 34

// ValidMCPSourceGrantID accepts only the canonical spelling emitted by NewID.
func ValidMCPSourceGrantID(id string) bool {
	if len(id) != 48 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !('0' <= id[i] && id[i] <= '9' || 'a' <= id[i] && id[i] <= 'f') {
			return false
		}
	}
	return true
}

type MCPGrantRequest struct {
	Version       uint64   `json:"version"`
	Names         []string `json:"names"`
	TTLSeconds    uint32   `json:"ttlSeconds"`
	SourceGrantID string   `json:"sourceGrantId,omitempty"`
}
type MCPGrantPlan struct {
	ID            string    `json:"id"`
	Operation     string    `json:"operation"`
	ConfigVersion uint64    `json:"configVersion"`
	Names         []string  `json:"names"`
	TTLSeconds    uint32    `json:"ttlSeconds"`
	Audience      string    `json:"audience"`
	Expires       time.Time `json:"expires"`
	GrantExpires  time.Time `json:"grantExpires"`
	SourceGrantID string    `json:"sourceGrantId,omitempty"`
}
type MCPGrantReceipt struct {
	ID        string    `json:"id"`
	PlanID    string    `json:"planId"`
	GrantID   string    `json:"grantId"`
	Operation string    `json:"operation"`
	Status    string    `json:"status"`
	Expires   time.Time `json:"expires"`
}
type MCPGrantView struct {
	PlanID             string    `json:"planId"`
	ID                 string    `json:"id"`
	Names              []string  `json:"names"`
	Expires            time.Time `json:"expires"`
	ConfigVersion      uint64    `json:"configVersion"`
	Status             string    `json:"status"`
	ReplacementStarted bool      `json:"replacementStarted,omitempty"`
}
type MCPGrantList struct {
	ObservedAt        time.Time      `json:"observedAt"`
	ProcessID         string         `json:"processId"`
	Available         bool           `json:"available"`
	Reason            string         `json:"reason,omitempty"`
	OwnerOffAvailable bool           `json:"ownerOffAvailable,omitempty"`
	ConfigVersion     uint64         `json:"configVersion"`
	Items             []MCPGrantView `json:"items"`
}
type MCPGrantAudit struct {
	GrantID       string    `json:"grantId"`
	Names         []string  `json:"names"`
	Expires       time.Time `json:"expires"`
	ConfigVersion uint64    `json:"configVersion"`
}
type MCPReadService struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
	Runtime string `json:"runtime"`
}
type MCPReadResult struct {
	ConfigVersion uint64           `json:"configVersion"`
	Services      []MCPReadService `json:"services"`
	EvidenceAt    time.Time        `json:"evidenceAt"`
}

// A copied outcome shares the one-time container, never copies its plaintext.
type MCPGrantSecret struct {
	mu    sync.Mutex
	value []byte
}

func (*MCPGrantSecret) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private MCP credential]") }
func (*MCPGrantSecret) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
func (s *MCPGrantSecret) Take() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := string(s.value)
	clear(s.value)
	s.value = nil
	return v
}

type MCPGrantOutcome struct {
	Receipt MCPGrantReceipt `json:"receipt"`
	Secret  *MCPGrantSecret `json:"-"`
}

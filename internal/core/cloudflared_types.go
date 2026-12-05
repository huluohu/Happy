package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/cloudflaredmanager"
	"time"
)

const cloudflaredFeatureSchema = 28
const cloudflaredPrepareOperation = "cloudflared.prepare"
const cloudflaredLiveBlocked = "remote_origin_scope_unproven"

type CloudflaredCredentialResolver interface {
	ResolveCloudflaredCredential(context.Context, string) ([]byte, error)
}
type CloudflaredDraft struct {
	Name          string `json:"name"`
	Version       uint64 `json:"version"`
	SourceService string `json:"sourceService"`
	TunnelID      string `json:"tunnelID"`
	Hostname      string `json:"hostname"`
}
type CloudflaredReview struct {
	ID              string                        `json:"id"`
	Operation       string                        `json:"operation"`
	Version         uint64                        `json:"version"`
	ConfigVersion   uint64                        `json:"configVersion"`
	IdentityVersion uint64                        `json:"identityVersion"`
	Name            string                        `json:"name"`
	SourceService   string                        `json:"sourceService"`
	Definition      cloudflaredmanager.Definition `json:"definition"`
	Component       cloudflaredmanager.Metadata   `json:"component"`
	LiveAvailable   bool                          `json:"liveAvailable"`
	BlockedReason   string                        `json:"blockedReason"`
	Expires         time.Time                     `json:"expires"`
	Digest          string                        `json:"digest"`
}
type cloudflaredRecord struct {
	Name             string                        `json:"name"`
	SourceService    string                        `json:"sourceService"`
	Definition       cloudflaredmanager.Definition `json:"definition"`
	Revision         uint64                        `json:"revision"`
	OwnerID          string                        `json:"ownerID"`
	IdentityEpoch    string                        `json:"identityEpoch"`
	CredentialSHA256 string                        `json:"credentialSHA256"`
	ComponentSHA256  string                        `json:"componentSHA256"`
	SourceSHA256     string                        `json:"sourceSHA256"`
	PlanID           string                        `json:"planID"`
	JobID            string                        `json:"jobID"`
	Digest           string                        `json:"digest"`
}
type cloudflaredDisk struct {
	Version  uint64              `json:"version"`
	Services []cloudflaredRecord `json:"services"`
}
type CloudflaredServiceState struct {
	Name          string                        `json:"name"`
	SourceService string                        `json:"sourceService"`
	Definition    cloudflaredmanager.Definition `json:"definition"`
	Revision      uint64                        `json:"revision"`
	Runtime       string                        `json:"runtime"`
	BlockedReason string                        `json:"blockedReason"`
	PlanID        string                        `json:"planID"`
	JobID         string                        `json:"jobID"`
	Digest        string                        `json:"digest"`
}
type CloudflaredState struct {
	Version            uint64                      `json:"version"`
	ConfigVersion      uint64                      `json:"configVersion"`
	ComponentAvailable bool                        `json:"componentAvailable"` // startup-admitted, not runtime health
	Component          cloudflaredmanager.Metadata `json:"component"`
	LiveAvailable      bool                        `json:"liveAvailable"`
	BlockedReason      string                      `json:"blockedReason"`
	Services           []CloudflaredServiceState   `json:"services"`
}

func cloudflaredHash(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func cloudflaredCredentialHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

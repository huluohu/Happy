// Package filebrowser defines the bounded private file protocol. Public records
// contain display metadata and receipt evidence, never payloads or authority.
package filebrowser

import "time"

const (
	MaxSafeInteger       uint64 = 1<<53 - 1
	MaxFileBytes         int64  = 16_777_216
	MaxFilesPerOwner            = 64
	MaxFilesTotal               = 256
	MaxManagedBytes      int64  = 134_217_728
	MetadataReserveBytes int64  = 4_194_304
	MaxPayloadBytes      int64  = 130_023_424
	MaxIndexBytes               = 2_097_152
	MaxRequestBytes             = 4_096
	MaxErrorBytes               = 1_024
	MaxReceiptsPerOwner         = 256
	MaxReceiptsTotal            = 1_024
	MaxTransfers                = 2
	MaxStages                   = 2
	MaxStagesPerSession         = 1
	MaxPreviews                 = 4
	MaxMutations                = 1
	MaxControls                 = 8
	CopyBufferBytes             = 32_768
	StageLifetime               = 600 * time.Second
	PreviewLifetime             = 120 * time.Second
	TransferTimeout             = 120 * time.Second
	IdleTimeout                 = 10 * time.Second
	ControlTimeout              = 8 * time.Second
	LivenessInterval            = 100 * time.Millisecond
)

type Item struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
	Revision uint64 `json:"revision"`
	Trashed  bool   `json:"trashed"`
}
type Stage struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Bytes     int64     `json:"bytes"`
	SHA256    *string   `json:"sha256"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expiresAt"`
}
type Limits struct {
	FileBytes     int64 `json:"fileBytes"`
	OwnerFiles    int   `json:"ownerFiles"`
	PayloadBytes  int64 `json:"payloadBytes"`
	OwnerReceipts int   `json:"ownerReceipts"`
}
type Snapshot struct {
	Schema      int       `json:"schema"`
	StoreID     string    `json:"storeId"`
	Version     uint64    `json:"version"`
	Blocked     bool      `json:"blocked"`
	Observation string    `json:"observation"`
	Items       []Item    `json:"items"`
	Stages      []Stage   `json:"stages"`
	Receipts    []Receipt `json:"receipts"`
	Limits      Limits    `json:"limits"`
}
type Plan struct {
	ID              string    `json:"id"`
	Operation       string    `json:"operation"`
	StoreID         string    `json:"storeId"`
	IdentityVersion uint64    `json:"identityVersion"`
	Version         uint64    `json:"version"`
	Before          *Item     `json:"before"`
	After           Item      `json:"after"`
	StageID         *string   `json:"stageId"`
	ExpiresAt       time.Time `json:"expiresAt"`
	Digest          string    `json:"digest"`
}
type Receipt struct {
	ID              string    `json:"id"`
	PlanID          string    `json:"planId"`
	Operation       string    `json:"operation"`
	StoreID         string    `json:"storeId"`
	IdentityVersion uint64    `json:"identityVersion"`
	StageID         *string   `json:"stageId"`
	PlanDigest      string    `json:"planDigest"`
	FileID          string    `json:"fileId"`
	BaseVersion     uint64    `json:"baseVersion"`
	ResultVersion   *uint64   `json:"resultVersion"`
	Before          *Item     `json:"before"`
	After           Item      `json:"after"`
	Status          string    `json:"status"`
	RecordedAt      time.Time `json:"recordedAt"`
}
type InitPlan struct {
	ID              string    `json:"id"`
	Operation       string    `json:"operation"`
	Version         uint64    `json:"version"`
	IdentityVersion uint64    `json:"identityVersion"`
	StoreID         string    `json:"storeId"`
	SchemaFloor     int       `json:"schemaFloor"`
	ExpiresAt       time.Time `json:"expiresAt"`
	Digest          string    `json:"digest"`
}

// Mutation has exactly one branch: publish uses StageID, trash/restore use
// FileID and Revision, and rename also requires Name. Version is required even
// at zero. DecodeExact checks presence independently of Go zero values and
// rejects mixed branches.
type Mutation struct {
	Operation string `json:"operation"`
	Version   uint64 `json:"version"`
	StageID   string `json:"stageId,omitempty"`
	FileID    string `json:"fileId,omitempty"`
	Revision  uint64 `json:"revision,omitempty"`
	Name      string `json:"name,omitempty"`
}
type ReserveRequest struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}
type StageRequest struct {
	StageID string `json:"stageId"`
}
type PlanRequest struct {
	PlanID string `json:"planId"`
}
type ExecuteRequest struct {
	PlanID string `json:"planId"`
	Key    string `json:"key"`
}
type DownloadRequest struct {
	FileID   string `json:"fileId"`
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"`
}
type InitializeRequest struct {
	Version uint64 `json:"version"`
}
type InitPlanRequest struct {
	PlanID string `json:"planId"`
}
type InitExecuteRequest struct {
	PlanID string `json:"planId"`
	Key    string `json:"key"`
}
type CancelResult struct {
	Cancelled bool `json:"cancelled"`
}
type ErrorResponse struct {
	Code string `json:"code"`
}

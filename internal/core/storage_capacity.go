package core

import (
	"context"
	"math"
	"strconv"
	"time"
)

// StorageCapacityReport describes only the configured management-data filesystem.
// It is not a custody assessment, quota, reservation or write-success guarantee.
type StorageCapacityReport struct {
	Schema             int              `json:"schema"`
	Target             string           `json:"target"`
	Status             string           `json:"status"`
	SampledAt          time.Time        `json:"sampledAt"`
	Capacity           *StorageCapacity `json:"capacity,omitempty"`
	Reason             string           `json:"reason,omitempty"`
	SecurityAssessment string           `json:"securityAssessment"`
}

type StorageCapacity struct {
	TotalBytes     string `json:"totalBytes"`
	FreeBytes      string `json:"freeBytes"`
	AvailableBytes string `json:"availableBytes"`
	ReadOnly       bool   `json:"readOnly"`
}

type storageCapacitySample struct {
	Total, Free, Available uint64
	ReadOnly               bool
}

type storageCapacitySource interface {
	Read() (storageCapacitySample, error)
	Close() error
}

type storageCapacityReason string

const (
	capacityPlatformUnsupported   storageCapacityReason = "platform_unsupported"
	capacityFilesystemUnsupported storageCapacityReason = "filesystem_unsupported"
	capacityObservationFailed     storageCapacityReason = "observation_failed"
	capacityInvalidObservation    storageCapacityReason = "invalid_observation"
)

func (e storageCapacityReason) Error() string { return string(e) }

type failedStorageCapacitySource struct{ reason storageCapacityReason }

func (s failedStorageCapacitySource) Read() (storageCapacitySample, error) {
	return storageCapacitySample{}, s.reason
}
func (failedStorageCapacitySource) Close() error { return nil }

func storageCapacityFromBlocks(blocks, free, available, unit uint64, readOnly bool) (storageCapacitySample, error) {
	if unit == 0 || blocks == 0 || free > blocks || available > free || blocks > math.MaxUint64/unit {
		return storageCapacitySample{}, capacityInvalidObservation
	}
	return storageCapacitySample{Total: blocks * unit, Free: free * unit, Available: available * unit, ReadOnly: readOnly}, nil
}

func storageCapacityReport(sample storageCapacitySample, err error, at time.Time) StorageCapacityReport {
	r := StorageCapacityReport{Schema: 1, Target: "management_data", SampledAt: at.UTC(), SecurityAssessment: "not_performed"}
	if err == nil && (sample.Total == 0 || sample.Free > sample.Total || sample.Available > sample.Free) {
		err = capacityInvalidObservation
	}
	if err == nil {
		r.Status = "observed"
		r.Capacity = &StorageCapacity{TotalBytes: strconv.FormatUint(sample.Total, 10), FreeBytes: strconv.FormatUint(sample.Free, 10), AvailableBytes: strconv.FormatUint(sample.Available, 10), ReadOnly: sample.ReadOnly}
		return r
	}
	r.Status = "unavailable"
	switch err {
	case capacityPlatformUnsupported, capacityFilesystemUnsupported:
		r.Status = "unsupported"
		r.Reason = err.Error()
	case capacityInvalidObservation:
		r.Reason = string(capacityInvalidObservation)
	default:
		r.Reason = string(capacityObservationFailed)
	}
	return r
}

// ReadStorageCapacity performs one synchronous read of the fixed configured
// target. A stalled native syscall can delay this request and Close; no detached
// goroutine or hard cancellation deadline is promised.
func (g *Gateway) ReadStorageCapacity(ctx context.Context, p Principal) (StorageCapacityReport, error) {
	if err := g.authorizePrincipal(p, false); err != nil {
		return StorageCapacityReport{}, err
	}
	if p.Role != "owner" || p.Scoped {
		return StorageCapacityReport{}, fail("forbidden")
	}
	if err := ctx.Err(); err != nil {
		return StorageCapacityReport{}, err
	}
	g.mu.Lock()
	if err := g.authorizeLocked(p, false); err != nil {
		g.mu.Unlock()
		return StorageCapacityReport{}, err
	}
	now := g.now()
	if g.storageCapacityActive || (g.storageCapacityAdmitted && now.Sub(g.storageCapacityLastAdmission) < time.Second) {
		g.mu.Unlock()
		return StorageCapacityReport{}, fail("storage_capacity_busy")
	}
	g.storageCapacityActive = true
	g.storageCapacityAdmitted = true
	g.storageCapacityLastAdmission = now
	g.storageCapacityWorkers.Add(1)
	source := g.storageCapacity
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.storageCapacityActive = false
		g.mu.Unlock()
		g.storageCapacityWorkers.Done()
	}()
	if err := ctx.Err(); err != nil {
		return StorageCapacityReport{}, err
	}
	var sample storageCapacitySample
	var err error
	if source == nil {
		err = capacityObservationFailed
	} else {
		sample, err = source.Read()
	}
	if canceled := ctx.Err(); canceled != nil {
		return StorageCapacityReport{}, canceled
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if auth := g.authorizeLocked(p, false); auth != nil {
		return StorageCapacityReport{}, auth
	}
	if canceled := ctx.Err(); canceled != nil {
		return StorageCapacityReport{}, canceled
	}
	return storageCapacityReport(sample, err, g.now()), nil
}

// Package dlnaservice implements a bounded read-only UPnP AV media service.
// It never imports paths or reuses management authentication. Callers must bind
// an owner's explicit public-media approval to ApprovedShareID/ApprovedDigest.
package dlnaservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Resource identifies an explicitly shared immutable media version, never a path.
// ETag is the lowercase SHA-256 of its bytes. Provider.Open must revalidate identity.
type Resource struct {
	ID       string
	Version  string
	Title    string
	MIME     string
	Size     int64
	ETag     string
	Modified time.Time
}
type Snapshot struct {
	ApprovalID string
	Resources  []Resource
}
type ReadSeekCloser interface {
	io.Reader
	io.Seeker
	io.Closer
}

// ResourceProvider is a trusted capability adapter. It must serve only the exact
// approved version and immutable bytes bound by ETag, and honor context cancellation.
// The service never resolves native filesystem paths or reads private stores.
type ResourceProvider interface {
	Snapshot(context.Context) (Snapshot, error)
	Open(context.Context, string, string) (ReadSeekCloser, error)
}

type Limits struct {
	MaxSnapshotBytes int64
	MaxItems         int
	MaxConcurrent    int
	MaxSOAPBytes     int64
	RequestTimeout   time.Duration
	IdleTimeout      time.Duration
}

// Config requires an exact content digest. Any content change needs a new Start
// with fresh caller approval. AllowedClients is a network exposure ACL, not login.
// This release intentionally permits only exact loopback listeners and peers.
type Config struct {
	Network               *NetworkScope
	ApprovedNetworkDigest string
	DeviceID              string
	FriendlyName          string
	GroupByMediaType      bool `json:"GroupByMediaType,omitempty"`
	HTTPListen            string
	AdvertiseURL          string
	ApprovedShareID       string
	ApprovedDigest        string
	AllowedClients        []netip.Prefix
	EventTargets          []netip.AddrPort
	SSDP                  *SSDPConfig
	Limits                Limits
}

// SSDPConfig opts into a UDP socket; nil emits no packets. Destinations are exact
// approved notification endpoints. Only IPv4 loopback is qualified in this slice.
type SSDPConfig struct {
	MulticastTTL  int
	Multicast     bool
	Listen        string
	NotifyTargets []netip.AddrPort
	MaxAge        time.Duration
}
type index struct {
	resources []Resource
	byID      map[string]Resource
	groups    map[string][]Resource
	digest    string
	updateID  uint32
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
var uuidPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var mediaMIMEs = map[string]string{"audio/mpeg": "object.item.audioItem.musicTrack", "audio/mp4": "object.item.audioItem", "audio/flac": "object.item.audioItem", "audio/wav": "object.item.audioItem", "audio/ogg": "object.item.audioItem", "video/mp4": "object.item.videoItem", "video/mpeg": "object.item.videoItem", "video/webm": "object.item.videoItem", "image/jpeg": "object.item.imageItem.photo", "image/png": "object.item.imageItem.photo"}

func textOK(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 || r == 0xFFFE || r == 0xFFFF {
			return false
		}
	}
	return true
}
func limits(l Limits) (Limits, error) {
	if l.MaxSnapshotBytes == 0 {
		l.MaxSnapshotBytes = 1 << 40
	}
	if l.MaxItems == 0 {
		l.MaxItems = 1024
	}
	if l.MaxConcurrent == 0 {
		l.MaxConcurrent = 16
	}
	if l.MaxSOAPBytes == 0 {
		l.MaxSOAPBytes = 64 << 10
	}
	if l.RequestTimeout == 0 {
		l.RequestTimeout = 2 * time.Hour
	}
	if l.IdleTimeout == 0 {
		l.IdleTimeout = 15 * time.Second
	}
	if l.MaxSnapshotBytes < 1 || l.MaxSnapshotBytes > 1<<50 || l.MaxItems < 1 || l.MaxItems > 4096 || l.MaxConcurrent < 1 || l.MaxConcurrent > 64 || l.MaxSOAPBytes < 1024 || l.MaxSOAPBytes > 256<<10 || l.RequestTimeout < time.Millisecond || l.RequestTimeout > 24*time.Hour || l.IdleTimeout < time.Millisecond || l.IdleTimeout > time.Minute {
		return l, errors.New("dlna_invalid_limits")
	}
	return l, nil
}

// Digest returns a canonical SHA-256 over approved metadata and content. Resource
// order is irrelevant; titles, type, timestamp, IDs and bytes are all bound.
func Digest(s Snapshot) (string, error) {
	idx, e := buildIndex(s, Limits{MaxSnapshotBytes: 1 << 50, MaxItems: 4096})
	if e != nil {
		return "", e
	}
	return idx.digest, nil
}
func buildIndex(s Snapshot, l Limits) (*index, error) {
	if !textOK(s.ApprovalID, 128) || len(s.Resources) > l.MaxItems {
		return nil, errors.New("dlna_invalid_snapshot")
	}
	out := &index{byID: map[string]Resource{}}
	total := int64(0)
	for _, r := range s.Resources {
		if !idPattern.MatchString(r.ID) || r.ID == "0" || !textOK(r.Version, 128) || !textOK(r.Title, 512) || r.Size < 0 || len(r.ETag) != 64 || !hexDigest(r.ETag) || mediaMIMEs[r.MIME] == "" || r.Modified.Year() < 1 || r.Modified.Year() > 9999 {
			return nil, errors.New("dlna_invalid_resource")
		}
		if _, ok := out.byID[r.ID]; ok {
			return nil, errors.New("dlna_duplicate_id")
		}
		if r.Size > l.MaxSnapshotBytes-total {
			return nil, errors.New("dlna_snapshot_budget")
		}
		total += r.Size
		r.Modified = r.Modified.UTC()
		out.resources = append(out.resources, r)
		out.byID[r.ID] = r
	}
	sort.Slice(out.resources, func(i, j int) bool { return out.resources[i].ID < out.resources[j].ID })
	h := sha256.New()
	enc := json.NewEncoder(h)
	_ = enc.Encode(s.ApprovalID)
	for _, r := range out.resources {
		_ = enc.Encode(r)
	}
	sum := h.Sum(nil)
	out.digest = hex.EncodeToString(sum)
	out.updateID = uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	return out, nil
}
func loadSnapshot(ctx context.Context, c Config, p ResourceProvider) (*index, error) {
	if ctx == nil || ctx.Err() != nil || p == nil {
		return nil, errors.New("dlna_provider_unavailable")
	}
	l, e := limits(c.Limits)
	if e != nil {
		return nil, e
	}
	s, e := p.Snapshot(ctx)
	if e != nil {
		return nil, fmt.Errorf("dlna_snapshot: %w", e)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.ApprovalID != c.ApprovedShareID || !textOK(c.ApprovedShareID, 128) || len(c.ApprovedDigest) != 64 || strings.ToLower(c.ApprovedDigest) != c.ApprovedDigest {
		return nil, errors.New("dlna_share_not_approved")
	}
	idx, e := buildIndex(s, l)
	if e != nil {
		return nil, e
	}
	if idx.digest != c.ApprovedDigest {
		return nil, errors.New("dlna_snapshot_changed")
	}
	if c.GroupByMediaType {
		idx.groups = make(map[string][]Resource, len(mediaGroups))
		for _, resource := range idx.resources {
			id := mediaGroupID(resource.MIME)
			idx.groups[id] = append(idx.groups[id], resource)
		}
		// Keep the content fingerprint unchanged: it seals the byte manifest.
		// Clients must see a distinct catalog generation for a grouped view.
		sum := sha256.Sum256([]byte("grouped-media-v1:" + idx.digest))
		idx.updateID = uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	}
	return idx, nil
}

func hexDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}

package iconlibrary

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrForbidden = errors.New("icon_forbidden")
	ErrConflict  = errors.New("icon_conflict")
	ErrDuplicate = errors.New("icon_duplicate")
	ErrCapacity  = errors.New("icon_capacity")
	ErrExpired   = errors.New("icon_expired")
	ErrNotFound  = errors.New("icon_not_found")
	ErrUncertain = errors.New("icon_storage_uncertain")
)

// Storage must use private custody, continuity checks, atomic replace and file
// plus directory fsync. An error may have committed; the caller never retries it.
type Storage interface {
	Load() ([]byte, error)
	Commit([]byte) error
	Close() error
}
type Access struct {
	Subject, Binding   string
	CanRead, CanManage bool
}
type Item struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	Asset
	Revision   uint64 `json:"revision"`
	Deleted    bool   `json:"deleted"`
	Builtin    bool   `json:"builtin"`
	Provenance string `json:"provenance,omitempty"`
}
type Builtin struct {
	ID, Name, Provenance string
	Tags                 []string
	Asset
}
type Snapshot struct {
	Version uint64 `json:"version"`
	Items   []Item `json:"items"`
	Blocked bool   `json:"blocked"`
}
type Mutation struct {
	Version   uint64   `json:"version"`
	Operation string   `json:"operation"`
	ID        string   `json:"id,omitempty"`
	Name      string   `json:"name,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Data      []byte   `json:"data,omitempty"`
}
type Plan struct {
	ID        string    `json:"id"`
	Operation string    `json:"operation"`
	Version   uint64    `json:"version"`
	Before    *Item     `json:"before"`
	After     *Item     `json:"after"`
	Expires   time.Time `json:"expires"`
	Digest    string    `json:"digest"`
}
type Receipt struct {
	ID      string `json:"id"`
	PlanID  string `json:"planId"`
	ItemID  string `json:"itemId"`
	Status  string `json:"status"`
	Version uint64 `json:"version"`
}
type record struct {
	Owner string `json:"owner"`
	Item  Item   `json:"item"`
}
type recorded struct {
	Owner   string  `json:"owner"`
	KeyHash string  `json:"keyHash"`
	Receipt Receipt `json:"receipt"`
}
type disk struct {
	Schema   int        `json:"schema"`
	Version  uint64     `json:"version"`
	Records  []record   `json:"records"`
	Receipts []recorded `json:"receipts"`
}
type pending struct {
	Plan             Plan
	Subject, Binding string
}
type Store struct {
	mu              sync.Mutex
	storage         Storage
	data            disk
	builtins        []Item
	plans           map[string]pending
	blocked, closed bool
	now             func() time.Time
}

var idPattern = regexp.MustCompile(`^(?:i|p|r)-[a-f0-9]{32}$`)
var builtinPattern = regexp.MustCompile(`^builtin-[a-z0-9-]{1,48}$`)

func newID(prefix string) string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}
func hash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func clone[T any](value T) T {
	raw, _ := json.Marshal(value)
	var out T
	_ = json.Unmarshal(raw, &out)
	return out
}
func Open(storage Storage, builtins []Builtin) (*Store, error) {
	if storage == nil || len(builtins) > 64 {
		return nil, ErrInvalid
	}
	raw, e := storage.Load()
	if e != nil {
		return nil, e
	}
	d := disk{Schema: 1, Records: []record{}, Receipts: []recorded{}}
	if raw != nil {
		d = disk{}
		if len(raw) > MaxSnapshotBytes || decodeExact(raw, &d) != nil || !validDisk(d) {
			return nil, ErrInvalid
		}
	}
	s := &Store{storage: storage, data: d, plans: map[string]pending{}, now: time.Now}
	seen := map[string]bool{}
	for _, b := range builtins {
		a, e := Normalize(b.Data)
		if e != nil || !bytes.Equal(a.Data, b.Data) || a.Hash != b.Hash || a.MediaType != b.MediaType || !builtinPattern.MatchString(b.ID) || seen[b.ID] || !validMetadata(b.Name, b.Tags) || !boundedText(b.Provenance, 160) {
			return nil, ErrInvalid
		}
		seen[b.ID] = true
		s.builtins = append(s.builtins, Item{ID: b.ID, Name: b.Name, Tags: append([]string{}, b.Tags...), Asset: a, Builtin: true, Provenance: b.Provenance})
	}
	return s, nil
}
func validDisk(d disk) bool {
	if d.Schema != 1 || d.Version > 9007199254740991 || len(d.Records) > MaxIcons || len(d.Receipts) > 128 || d.Records == nil || d.Receipts == nil {
		return false
	}
	if (d.Version == 0) != (len(d.Records) == 0 && len(d.Receipts) == 0) {
		return false
	}
	ids := map[string]bool{}
	names := map[string]bool{}
	hashes := map[string]bool{}
	size := 0
	for _, r := range d.Records {
		i := r.Item
		a, e := Normalize(i.Data)
		key := r.Owner + "\x00" + strings.ToLower(i.Name)
		h := r.Owner + "\x00" + i.Hash
		if e != nil || !bytes.Equal(a.Data, i.Data) || a.Hash != i.Hash || a.MediaType != i.MediaType || !boundedText(r.Owner, 160) || !strings.HasPrefix(i.ID, "i-") || !idPattern.MatchString(i.ID) || ids[i.ID] || names[key] || hashes[h] || i.Builtin || i.Provenance != "" || !validMetadata(i.Name, i.Tags) || i.Revision < 1 || i.Revision > d.Version {
			return false
		}
		ids[i.ID] = true
		names[key] = true
		hashes[h] = true
		size += len(i.Data)
	}
	if size > MaxContentBytes {
		return false
	}
	prev := uint64(0)
	plans := map[string]bool{}
	keys := map[string]bool{}
	receipts := map[string]bool{}
	for _, r := range d.Receipts {
		v := r.Receipt
		key := r.Owner + "\x00" + r.KeyHash
		if !boundedText(r.Owner, 160) || !idPattern.MatchString(v.ID) || !strings.HasPrefix(v.ID, "r-") || receipts[v.ID] || !idPattern.MatchString(v.PlanID) || !strings.HasPrefix(v.PlanID, "p-") || plans[v.PlanID] || keys[key] || len(r.KeyHash) != 64 || v.Status != "succeeded" || v.Version <= prev || v.Version > d.Version || !ids[v.ItemID] {
			return false
		}
		prev = v.Version
		plans[v.PlanID] = true
		receipts[v.ID] = true
		keys[key] = true
	}
	return d.Version == 0 || prev == d.Version
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.plans = nil
	return s.storage.Close()
}
func authorized(a Access, write bool) bool {
	return boundedText(a.Subject, 160) && boundedText(a.Binding, 160) && a.CanRead && (!write || a.CanManage)
}
func (s *Store) List(a Access) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, false) {
		return Snapshot{}, ErrForbidden
	}
	if s.closed {
		return Snapshot{}, ErrUncertain
	}
	out := Snapshot{Version: s.data.Version, Items: []Item{}, Blocked: s.blocked}
	out.Items = append(out.Items, s.builtins...)
	for _, r := range s.data.Records {
		if r.Owner == a.Subject {
			out.Items = append(out.Items, r.Item)
		}
	}
	return clone(out), nil
}
func (s *Store) Preview(a Access, m Mutation) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, true) {
		return Plan{}, ErrForbidden
	}
	if s.blocked || s.closed {
		return Plan{}, ErrUncertain
	}
	if m.Version != s.data.Version {
		return Plan{}, ErrConflict
	}
	now := s.now()
	for id, p := range s.plans {
		if !p.Plan.Expires.After(now) {
			delete(s.plans, id)
		}
	}
	if len(s.plans) >= 32 {
		return Plan{}, ErrCapacity
	}
	var before *Item
	for _, r := range s.data.Records {
		if r.Item.ID == m.ID && r.Owner == a.Subject {
			i := clone(r.Item)
			before = &i
			break
		}
	}
	if strings.HasPrefix(m.ID, "builtin-") {
		return Plan{}, ErrForbidden
	}
	var after Item
	switch m.Operation {
	case "import":
		if m.ID != "" || len(s.data.Records) >= MaxIcons {
			return Plan{}, ErrCapacity
		}
		if !validMetadata(m.Name, m.Tags) {
			return Plan{}, ErrInvalid
		}
		asset, e := Normalize(m.Data)
		if e != nil {
			return Plan{}, e
		}
		after = Item{ID: newID("i"), Name: m.Name, Tags: slices.Clone(m.Tags), Asset: asset}
	case "update":
		if before == nil {
			return Plan{}, ErrNotFound
		}
		if before.Deleted || !validMetadata(m.Name, m.Tags) {
			return Plan{}, ErrInvalid
		}
		after = clone(*before)
		after.Name = m.Name
		after.Tags = slices.Clone(m.Tags)
		if len(m.Data) > 0 {
			asset, e := Normalize(m.Data)
			if e != nil {
				return Plan{}, e
			}
			after.Asset = asset
		}
	case "delete", "restore":
		if before == nil {
			return Plan{}, ErrNotFound
		}
		if len(m.Data) > 0 || m.Name != "" || len(m.Tags) > 0 || before.Deleted == (m.Operation == "delete") {
			return Plan{}, ErrInvalid
		}
		after = clone(*before)
		after.Deleted = m.Operation == "delete"
	default:
		return Plan{}, ErrInvalid
	}
	if after.Tags == nil {
		after.Tags = []string{}
	}
	after.Revision = s.data.Version + 1
	size := len(after.Data)
	for _, r := range s.data.Records {
		if r.Item.ID == after.ID {
			continue
		}
		size += len(r.Item.Data)
		if r.Owner == a.Subject && (strings.EqualFold(r.Item.Name, after.Name) || r.Item.Hash == after.Hash) {
			return Plan{}, ErrDuplicate
		}
	}
	if size > MaxContentBytes || after.Revision > 9007199254740991 {
		return Plan{}, ErrCapacity
	}
	p := Plan{ID: newID("p"), Operation: m.Operation, Version: s.data.Version, Before: before, After: &after, Expires: now.Add(2 * time.Minute)}
	raw, _ := json.Marshal(p)
	p.Digest = hash(raw)
	s.plans[p.ID] = pending{Plan: p, Subject: a.Subject, Binding: a.Binding}
	return clone(p), nil
}
func validKey(key string) bool { return len(key) >= 16 && len(key) <= 80 && boundedText(key, 80) }
func (s *Store) receipt(a Access, id, key string) (Receipt, error) {
	for _, r := range s.data.Receipts {
		if r.Receipt.PlanID == id && r.Owner == a.Subject && r.KeyHash == hash([]byte(key)) {
			return r.Receipt, nil
		}
	}
	return Receipt{}, ErrNotFound
}
func (s *Store) Receipt(a Access, id, key string) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, false) {
		return Receipt{}, ErrForbidden
	}
	if !validKey(key) || !idPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if s.closed {
		return Receipt{}, ErrUncertain
	}
	r, e := s.receipt(a, id, key)
	if e != nil && s.blocked {
		return Receipt{}, ErrUncertain
	}
	return r, e
}
func (s *Store) Execute(a Access, id, key string) (Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, true) {
		return Receipt{}, ErrForbidden
	}
	if s.closed || s.blocked {
		return Receipt{}, ErrUncertain
	}
	if !validKey(key) || !idPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if r, e := s.receipt(a, id, key); e == nil {
		return r, nil
	}
	for _, r := range s.data.Receipts {
		if r.Receipt.PlanID == id || (r.Owner == a.Subject && r.KeyHash == hash([]byte(key))) {
			return Receipt{}, ErrConflict
		}
	}
	p, ok := s.plans[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	if p.Subject != a.Subject || p.Binding != a.Binding {
		return Receipt{}, ErrForbidden
	}
	if !p.Plan.Expires.After(s.now()) {
		delete(s.plans, id)
		return Receipt{}, ErrExpired
	}
	if p.Plan.Version != s.data.Version {
		return Receipt{}, ErrConflict
	}
	next := clone(s.data)
	next.Version++
	found := false
	for i := range next.Records {
		if next.Records[i].Item.ID == p.Plan.After.ID {
			next.Records[i].Item = clone(*p.Plan.After)
			found = true
			break
		}
	}
	if !found {
		next.Records = append(next.Records, record{Owner: a.Subject, Item: clone(*p.Plan.After)})
	}
	r := Receipt{ID: newID("r"), PlanID: id, ItemID: p.Plan.After.ID, Status: "succeeded", Version: next.Version}
	next.Receipts = append(next.Receipts, recorded{Owner: a.Subject, KeyHash: hash([]byte(key)), Receipt: r})
	if len(next.Receipts) > 128 {
		next.Receipts = next.Receipts[len(next.Receipts)-128:]
	}
	raw, e := json.Marshal(next)
	if e != nil || len(raw) > MaxSnapshotBytes {
		return Receipt{}, ErrCapacity
	}
	if e = s.storage.Commit(raw); e != nil {
		s.blocked = true
		return Receipt{}, ErrUncertain
	}
	s.data = next
	delete(s.plans, id)
	return r, nil
}
func (s *Store) Cancel(a Access, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, true) {
		return ErrForbidden
	}
	if s.blocked || s.closed {
		return ErrUncertain
	}
	p, ok := s.plans[id]
	if !ok {
		return ErrNotFound
	}
	if p.Subject != a.Subject || p.Binding != a.Binding {
		return ErrForbidden
	}
	delete(s.plans, id)
	return nil
}

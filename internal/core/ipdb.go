package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

type IPDatabase struct {
	Format  string `json:"format"`
	Family  int    `json:"family"`
	SHA256  string `json:"sha256"`
	Bytes   int    `json:"bytes"`
	Source  string `json:"source"`
	License string `json:"license"`
}

type ipDatabase struct {
	data   []byte
	vector []byte
	info   IPDatabase
}

const ipdbMaxBytes = 16 << 20
const xdbBase = 256 + 256*256*8

// Fully validate offsets before the official in-memory parser can slice them.
// Bounds are computed as int only after the uint32 values are widened on all targets.
func parseIPDatabase(data []byte) (*ipDatabase, error) {
	if len(data) < xdbBase || len(data) > ipdbMaxBytes {
		return nil, fail("ipdb_limit")
	}
	h, e := xdb.LoadHeaderFromBuff(data)
	if e != nil {
		return nil, fail("ipdb_invalid")
	}
	if h.IndexPolicy != xdb.VectorIndexPolicy || h.Version != 2 && h.Version != 3 || h.Version == 3 && h.RuntimePtrBytes != 4 {
		return nil, fail("ipdb_format")
	}
	v, e := xdb.VersionFromHeader(h)
	if e != nil {
		return nil, fail("ipdb_format")
	}
	start, end := uint64(h.StartIndexPtr), uint64(h.EndIndexPtr)
	size, n := uint64(v.SegmentIndexSize), v.Bytes
	if start < xdbBase || end < start || (end-start)%size != 0 || end+size > uint64(len(data)) {
		return nil, fail("ipdb_invalid")
	}
	expected := make([]uint32, 256*256*2)
	var previous []byte
	var validationWork uint64
	addr := func(b []byte) []byte {
		r := append([]byte{}, b...)
		if n == 4 {
			r[0], r[1], r[2], r[3] = r[3], r[2], r[1], r[0]
		}
		return r
	}
	for offset := start; offset <= end; offset += size {
		segment := data[int(offset):int(offset+size)]
		lo, hi := addr(segment[:n]), addr(segment[n:2*n])
		if bytes.Compare(lo, hi) > 0 || previous != nil && bytes.Compare(previous, lo) >= 0 {
			return nil, fail("ipdb_invalid")
		}
		previous = hi
		length, ptr := uint64(binary.LittleEndian.Uint16(segment[2*n:])), uint64(binary.LittleEndian.Uint32(segment[2*n+2:]))
		if length > 2048 || length > 0 && (ptr < xdbBase || ptr+length > start) {
			return nil, fail("ipdb_invalid")
		}
		validationWork += length
		if validationWork > 64<<20 {
			return nil, fail("ipdb_limit")
		}
		if length > 0 {
			text := data[int(ptr):int(ptr+length)]
			if !utf8.Valid(text) {
				return nil, fail("ipdb_invalid")
			}
			for _, r := range string(text) {
				if unicode.IsControl(r) {
					return nil, fail("ipdb_invalid")
				}
			}
		}
		first, last := int(lo[0])*256+int(lo[1]), int(hi[0])*256+int(hi[1])
		for bucket := first; bucket <= last; bucket++ {
			if expected[bucket*2] == 0 {
				expected[bucket*2] = uint32(offset)
			}
			expected[bucket*2+1] = uint32(offset)
		}
	}
	vector := make([]byte, 65536*8)
	for bucket := 0; bucket < 65536; bucket++ {
		p := 256 + bucket*8
		actualEnd := binary.LittleEndian.Uint32(data[p+4:])
		last := expected[bucket*2+1]
		// Official maker emits one-past end pointers; older XDB writers emit
		// inclusive ends. Accept both exact forms, never an arbitrary slice range.
		validEnd := actualEnd == last || last != 0 && uint64(actualEnd) == uint64(last)+size
		if binary.LittleEndian.Uint32(data[p:]) != expected[bucket*2] || !validEnd {
			return nil, fail("ipdb_invalid")
		}
		binary.LittleEndian.PutUint32(vector[bucket*8:], expected[bucket*2])
		binary.LittleEndian.PutUint32(vector[bucket*8+4:], last)
	}
	hash := sha256.Sum256(data)
	return &ipDatabase{data: append([]byte{}, data...), vector: vector, info: IPDatabase{Format: "ip2region-xdb", Family: v.Id, SHA256: hex.EncodeToString(hash[:]), Bytes: len(data)}}, nil
}
func (d *ipDatabase) lookup(ip netip.Addr) (string, error) {
	if !ip.IsValid() || ip.Zone() != "" {
		return "", fail("ipdb_address")
	}
	ip = ip.Unmap()
	v := xdb.IPv4
	if d.info.Family == 6 {
		v = xdb.IPv6
	}
	if ip.Is4() != (d.info.Family == 4) {
		return "", fail("ipdb_family")
	}
	// The official searcher mutates its IO counter; create a cheap per-request
	// instance sharing only immutable validated bytes, with no shared mutable state.
	// A bounded Reader additionally protects the official one-past index form;
	// even a miss at EOF cannot cause an out-of-range memory slice.
	searcher := xdb.INewSearcher(v, ipdbReader{bytes.NewReader(d.data)}, d.vector, nil)
	defer searcher.Close()
	result, e := searcher.Search(ip.AsSlice())
	if e != nil {
		return "", fail("ipdb_invalid")
	}
	return result, nil
}

// IPDBLookup identifies both configuration and content versions; no address is sent externally.
type IPDBLookup struct {
	Name     string     `json:"name"`
	Address  string     `json:"address"`
	Region   string     `json:"region"`
	Version  uint64     `json:"version"`
	Database IPDatabase `json:"database"`
}

func cleanIPDBText(s string) bool {
	if s == "" || len(s) > 256 || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func sameIPDB(a, b *IPDatabase) bool { return a != nil && b != nil && *a == *b }
func validateIPDBSpec(s Spec) error {
	if s.IPDBPriority < 0 || s.IPDBPriority > 4 {
		return fail("ipdb_priority")
	}
	m := s.Database
	if m == nil || !namePattern.MatchString(s.Name) || m.Format != "ip2region-xdb" || m.Family != 4 && m.Family != 6 || m.Bytes < xdbBase || m.Bytes > ipdbMaxBytes || len(m.SHA256) != 64 || !cleanIPDBText(m.Source) || !cleanIPDBText(m.License) {
		return fail("ipdb_invalid")
	}
	hash, e := hex.DecodeString(m.SHA256)
	if e != nil || hex.EncodeToString(hash) != m.SHA256 {
		return fail("ipdb_invalid")
	}
	expected := Spec{Kind: "ipdb", Name: s.Name, Enabled: s.Enabled, Database: m, IPDBPriority: s.IPDBPriority}
	if !reflect.DeepEqual(s, expected) {
		return fail("ipdb_invalid")
	}
	return nil
}
func (g *Gateway) PreviewIPDatabase(p Principal, name, source, license string, data []byte, priorities ...int) (Plan, error) {
	if e := authorize(p, true); e != nil {
		return Plan{}, e
	}
	if !auditAccess(p, name) {
		return Plan{}, fail("forbidden")
	}
	if !namePattern.MatchString(name) || !cleanIPDBText(source) || !cleanIPDBText(license) {
		return Plan{}, fail("ipdb_invalid")
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return Plan{}, fail("ipdb_platform_unavailable")
	}
	select {
	case g.ipdbBudget <- struct{}{}:
		defer func() { <-g.ipdbBudget }()
	default:
		return Plan{}, fail("ipdb_busy")
	}
	if e := g.authorizePrincipal(p, true); e != nil {
		return Plan{}, e
	}
	db, e := parseIPDatabase(data)
	if e != nil {
		return Plan{}, e
	}
	priority := 0
	if len(priorities) > 1 {
		return Plan{}, fail("ipdb_priority")
	}
	if len(priorities) == 1 {
		priority = priorities[0]
	}
	db.info.Source = source
	db.info.License = license
	return g.preview(p, Spec{Kind: "ipdb", Name: name, Enabled: true, Database: &db.info, IPDBPriority: priority}, db)
}
func (g *Gateway) QueryIPDatabase(p Principal, name, address string) (IPDBLookup, error) {
	if e := authorize(p, false); e != nil {
		return IPDBLookup{}, e
	}
	if !auditAccess(p, name) {
		return IPDBLookup{}, fail("forbidden")
	}
	if !namePattern.MatchString(name) || len(address) > 64 {
		return IPDBLookup{}, fail("ipdb_address")
	}
	ip, e := netip.ParseAddr(address)
	if e != nil || ip.Zone() != "" {
		return IPDBLookup{}, fail("ipdb_address")
	}
	select {
	case g.ipdbReadBudget <- struct{}{}:
		defer func() { <-g.ipdbReadBudget }()
	default:
		return IPDBLookup{}, fail("ipdb_busy")
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return IPDBLookup{}, e
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return IPDBLookup{}, fail("recovery_required")
	}
	if g.closed {
		g.mu.Unlock()
		return IPDBLookup{}, fail("closed")
	}
	db := g.ipdbActive[name]
	version := g.state.Version
	g.mu.Unlock()
	if db == nil {
		return IPDBLookup{}, fail("ipdb_unavailable")
	}
	region, e := db.lookup(ip)
	if e != nil {
		return IPDBLookup{}, e
	}
	return IPDBLookup{Name: name, Address: ip.Unmap().String(), Region: region, Version: version, Database: db.info}, nil
}
func (g *Gateway) ipdbRoot() (*os.Root, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil, fail("ipdb_platform_unavailable")
	}
	path := filepath.Join(filepath.Dir(g.path), "ipdb")
	if e := os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
		return nil, fail("ipdb_storage")
	}
	root, e := plainRoot(path)
	if e != nil {
		return nil, fail("ipdb_storage")
	}
	return root, nil
}
func readIPDB(root *os.Root, hash string) ([]byte, error) {
	f, e := siteOpen(root, hash+".xdb")
	if e != nil {
		return nil, fail("ipdb_unavailable")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !singleLink(info) || info.Size() > ipdbMaxBytes {
		return nil, fail("ipdb_unavailable")
	}
	b, e := io.ReadAll(io.LimitReader(f, ipdbMaxBytes+1))
	if e != nil || len(b) > ipdbMaxBytes {
		return nil, fail("ipdb_unavailable")
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != hash {
		return nil, fail("ipdb_unavailable")
	}
	return b, nil
}
func (g *Gateway) loadIPDatabase(s Spec) (*ipDatabase, error) {
	if validateIPDBSpec(s) != nil {
		return nil, fail("ipdb_invalid")
	}
	root, e := g.ipdbRoot()
	if e != nil {
		return nil, e
	}
	defer root.Close()
	b, e := readIPDB(root, s.Database.SHA256)
	if e != nil {
		return nil, e
	}
	db, e := parseIPDatabase(b)
	if e != nil {
		return nil, e
	}
	if db.info.Family != s.Database.Family || db.info.Bytes != s.Database.Bytes {
		return nil, fail("ipdb_invalid")
	}
	db.info = *s.Database
	return db, nil
}
func (g *Gateway) storeIPDatabase(db *ipDatabase) error {
	root, e := g.ipdbRoot()
	if e != nil {
		return e
	}
	defer root.Close()
	name := db.info.SHA256 + ".xdb"
	if _, e = root.Lstat(name); e == nil {
		if _, e = readIPDB(root, db.info.SHA256); e != nil {
			return e
		}
		f, e := siteOpen(root, name)
		if e != nil {
			return fail("ipdb_storage")
		}
		info, e := f.Stat()
		if e != nil || !singleLink(info) {
			f.Close()
			return fail("ipdb_storage")
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return fail("ipdb_storage")
		}
		return syncIPDBDirectory(root)
	}
	dir, e := siteOpen(root, ".")
	if e != nil {
		return fail("ipdb_storage")
	}
	entries, e := dir.ReadDir(33)
	dir.Close()
	if e != nil && e != io.EOF || len(entries) >= 32 {
		return fail("ipdb_limit")
	}
	total := int64(len(db.data))
	for _, entry := range entries {
		info, e := root.Lstat(entry.Name())
		if e != nil || !info.Mode().IsRegular() || !singleLink(info) {
			return fail("ipdb_storage")
		}
		total += info.Size()
	}
	if total > 128<<20 {
		return fail("ipdb_limit")
	}
	temporary := ".import-" + NewID()
	file, e := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fail("ipdb_storage")
	}
	defer root.Remove(temporary)
	_, e = file.Write(db.data)
	if e == nil {
		e = file.Sync()
	}
	ce := file.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return fail("ipdb_storage")
	}
	if e = root.Rename(temporary, name); e != nil {
		return fail("ipdb_storage")
	}
	dir, e = siteOpen(root, ".")
	if e != nil {
		return fail("ipdb_storage")
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return fail("ipdb_storage")
	}
	_, e = readIPDB(root, db.info.SHA256)
	return e
}

type ipdbReader struct{ *bytes.Reader }

func (ipdbReader) Close() error { return nil }

func syncIPDBDirectory(root *os.Root) error {
	dir, e := siteOpen(root, ".")
	if e != nil {
		return fail("ipdb_storage")
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return fail("ipdb_storage")
	}
	return nil
}

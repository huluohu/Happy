package core

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Synthetic standards-conforming vector XDB. No real geolocation source data.
// The official parser independently reads these bytes in the adapter.
func syntheticXDB(family int, region string) []byte {
	const base = 256 + 256*256*8
	n := 4
	if family == 6 {
		n = 16
	}
	size := n*2 + 6
	start := base + len(region)
	b := make([]byte, start+size)
	put := binary.LittleEndian.PutUint32
	binary.LittleEndian.PutUint16(b, 3)
	binary.LittleEndian.PutUint16(b[2:], 1)
	binary.LittleEndian.PutUint16(b[16:], uint16(family))
	binary.LittleEndian.PutUint16(b[18:], 4)
	put(b[8:], uint32(start))
	put(b[12:], uint32(start))
	copy(b[base:], region)
	// One entire address-family range, synthetic result for every address.
	for i := n; i < 2*n; i++ {
		b[start+i] = 255
	}
	binary.LittleEndian.PutUint16(b[start+2*n:], uint16(len(region)))
	put(b[start+2*n+2:], base)
	for i := 256; i < base; i += 8 {
		put(b[i:], uint32(start))
		put(b[i+4:], uint32(start))
	}
	return b
}

func TestIPDatabaseRealXDBFamiliesAndCorruption(t *testing.T) {
	for _, family := range []int{4, 6} {
		b := syntheticXDB(family, "TEST|Synthetic|No real location")
		db, e := parseIPDatabase(b)
		if e != nil {
			t.Fatal(e)
		}
		ip := netip.MustParseAddr("192.0.2.4")
		if family == 6 {
			ip = netip.MustParseAddr("2001:db8::4")
		}
		region, e := db.lookup(ip)
		if e != nil || region != "TEST|Synthetic|No real location" {
			t.Fatalf("%q %v", region, e)
		}
		for _, at := range []int{0, 2, 8, 12, 16, 18, 256, len(b) - 4} {
			bad := append([]byte{}, b...)
			bad[at] = 255
			if _, e := parseIPDatabase(bad); e == nil {
				t.Fatalf("accepted damaged field %d", at)
			}
		}
		for _, length := range []int{0, 19, 256, 524543, len(b) - 1} {
			if _, e := parseIPDatabase(b[:length]); e == nil {
				t.Fatal("accepted truncated XDB")
			}
		}
	}
}

func TestIPDatabaseApprovedImportQueryDisableRestart(t *testing.T) {
	g := openTest(t)
	raw := syntheticXDB(4, "TEST|Synthetic")
	plan, e := g.PreviewIPDatabase(owner, "geo-test", "Synthetic fixture", "Project authored", raw)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.QueryIPDatabase(owner, "geo-test", "192.0.2.1")
	code(t, e, "ipdb_unavailable")
	raw[len(raw)-1] = 255 // caller cannot mutate a frozen preview
	viewer := owner
	viewer.Role = "viewer"
	_, e = g.Execute(viewer, plan.ID, "ipdb-key")
	code(t, e, "forbidden")
	foreign := owner
	foreign.Session = "other"
	_, e = g.Execute(foreign, plan.ID, "ipdb-key")
	code(t, e, "approval_binding")
	job, e := g.Execute(owner, plan.ID, "ipdb-key")
	if e != nil || job.Status != "succeeded" {
		t.Fatalf("%+v %v", job, e)
	}
	result, e := g.QueryIPDatabase(owner, "geo-test", "192.0.2.1")
	if e != nil || result.Region != "TEST|Synthetic" || result.Version != 1 {
		t.Fatalf("%+v %v", result, e)
	}
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"other": true}
	_, e = g.QueryIPDatabase(scoped, "geo-test", "192.0.2.1")
	code(t, e, "forbidden")
	again, e := g.Execute(owner, plan.ID, "ipdb-key")
	if e != nil || again.ID != job.ID {
		t.Fatal(again, e)
	}
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	result, e = g.QueryIPDatabase(owner, "geo-test", "192.0.2.1")
	if e != nil || result.Region != "TEST|Synthetic" {
		t.Fatal(result, e)
	}
	s := plan.After
	s.Enabled = false
	off, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, off.ID, "off-key"); e != nil {
		t.Fatal(e)
	}
	_, e = g.QueryIPDatabase(owner, "geo-test", "192.0.2.1")
	code(t, e, "ipdb_unavailable")
}

func TestIPDatabaseApprovalInvalidationAndUntrustedFiles(t *testing.T) {
	g := openTest(t)
	b := syntheticXDB(6, "TEST|IPv6")
	plan, e := g.PreviewIPDatabase(owner, "v6", "Synthetic", "Project authored", b)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Cancel(owner, plan.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, plan.ID, "cancel-key")
	code(t, e, "cancelled")
	plan, e = g.PreviewIPDatabase(owner, "v6", "Synthetic", "Project authored", b)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return plan.Expires.Add(time.Second) }
	_, e = g.Execute(owner, plan.ID, "expired-key")
	code(t, e, "approval_expired")
	g.now = time.Now
	plan, e = g.PreviewIPDatabase(owner, "v6", "Synthetic", "Project authored", b)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Preview(owner, plan.After)
	code(t, e, "ipdb_import_required")
	if _, e = g.Execute(owner, plan.ID, "v6-key"); e != nil {
		t.Fatal(e)
	}
	_, e = g.QueryIPDatabase(owner, "v6", "192.0.2.1")
	code(t, e, "ipdb_family")
	for _, a := range []string{"example.test", "::1%lo0", "192.0.2.1:80", "http://127.0.0.1"} {
		_, e = g.QueryIPDatabase(owner, "v6", a)
		code(t, e, "ipdb_address")
	}
	path := g.path
	g.Close()
	blob := filepath.Join(filepath.Dir(path), "ipdb", plan.After.Database.SHA256+".xdb")
	if e = os.WriteFile(blob, []byte("damaged"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	_, e = g.QueryIPDatabase(owner, "v6", "2001:db8::1")
	code(t, e, "ipdb_unavailable")
	state, _ := g.Snapshot(owner)
	if state.AppliedVersion != 0 || state.Runtime["v6"] != "failed" {
		t.Fatal(state)
	}
}

func TestIPDatabaseOfficialMakerFixtures(t *testing.T) {
	for _, f := range []int{4, 6} {
		file := "testdata/ipdb/v4.xdb"
		ip := "192.0.2.8"
		outside := "198.51.100.8"
		if f == 6 {
			file = "testdata/ipdb/v6.xdb"
			ip = "2001:db8::8"
			outside = "2001:db9::8"
		}
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		db, e := parseIPDatabase(b)
		if e != nil {
			t.Fatal(file, e)
		}
		for _, q := range []struct{ address, want string }{{ip, "TEST|Documentation|Synthetic"}, {outside, "TEST|Outside|Synthetic"}} {
			got, e := db.lookup(netip.MustParseAddr(q.address))
			if e != nil || got != q.want {
				t.Fatal(file, q.address, got, e)
			}
		}
	}
}

func TestIPDatabaseOnePastVectorCannotReadTrailingUnvalidatedSegment(t *testing.T) {
	b := syntheticXDB(4, "Synthetic")
	start := int(binary.LittleEndian.Uint32(b[8:]))
	put := binary.LittleEndian.PutUint32
	for at := 256; at < xdbBase; at++ {
		b[at] = 0
	}
	put(b[start:], 0xc0000200)
	put(b[start+4:], 0xc00002ff)
	at := 256 + (192*256)*8
	put(b[at:], uint32(start))
	put(b[at+4:], uint32(start+14))
	// A fake segment in trailing data must never be queried by one-past ranges.
	fake := make([]byte, 14)
	put(fake, 0xc0000300)
	put(fake[4:], 0xc00003ff)
	binary.LittleEndian.PutUint16(fake[8:], 9)
	put(fake[10:], 0)
	b = append(b, fake...)
	db, e := parseIPDatabase(b)
	if e != nil {
		t.Fatal(e)
	}
	got, e := db.lookup(netip.MustParseAddr("192.0.3.1"))
	if e != nil || got != "" {
		t.Fatalf("read trailing fake segment: %q %v", got, e)
	}
}
func TestIPDatabaseUnknownPersistenceCannotRelabelOldActiveVersion(t *testing.T) {
	for at := 1; at <= 3; at++ {
		for _, after := range []bool{false, true} {
			g := openTest(t)
			plan, e := g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", syntheticXDB(4, "old"))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(owner, plan.ID, "old-key"); e != nil {
				t.Fatal(e)
			}
			plan, e = g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", syntheticXDB(4, "new"))
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: at, after: after}
			_, e = g.Execute(owner, plan.ID, "new-key")
			code(t, e, "outcome_unknown")
			_, e = g.QueryIPDatabase(owner, "db", "192.0.2.1")
			code(t, e, "recovery_required")
			retry, e := g.Execute(owner, plan.ID, "new-key")
			if e != nil || retry.Status != "unknown" {
				t.Fatal(retry, e)
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			got, e := reopened.QueryIPDatabase(owner, "db", "192.0.2.1")
			if e != nil {
				t.Fatal(e)
			}
			if got.Version == 1 && got.Region != "old" || got.Version == 2 && got.Region != "new" {
				t.Fatal(got)
			}
			reopened.Close()
		}
	}
}
func TestIPDatabaseFrozenApprovalConcurrentQueriesAndScope(t *testing.T) {
	g := openTest(t)
	plan, e := g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", syntheticXDB(6, "safe"))
	if e != nil {
		t.Fatal(e)
	}
	plan.After.Database.SHA256 = "attacker mutation"
	if _, e = g.Execute(owner, plan.ID, "frozen-key"); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				got, e := g.QueryIPDatabase(owner, "db", "2001:db8::1")
				if e != nil || got.Region != "safe" {
					t.Errorf("%+v %v", got, e)
				}
			}
		}()
	}
	wg.Wait()
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"other": true}
	_, e = g.Execute(scoped, plan.ID, "frozen-key")
	code(t, e, "forbidden")
}
func TestIPDatabaseRejectsUnsafeBlobAndBudgets(t *testing.T) {
	g := openTest(t)
	plan, e := g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", syntheticXDB(4, "safe"))
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(filepath.Dir(g.path), "ipdb")
	os.Mkdir(base, 0700)
	private := filepath.Join(t.TempDir(), "private")
	os.WriteFile(private, []byte("private sentinel"), 0600)
	if e = os.Symlink(private, filepath.Join(base, plan.After.Database.SHA256+".xdb")); e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(owner, plan.ID, "symlink-key")
	if e != nil || job.Status != "failed" {
		t.Fatal(job, e)
	}
	saved, _ := os.ReadFile(private)
	if string(saved) != "private sentinel" {
		t.Fatal("private file touched")
	}
	_, e = g.QueryIPDatabase(owner, "db", "192.0.2.1")
	code(t, e, "ipdb_unavailable")
	if _, e = parseIPDatabase(make([]byte, ipdbMaxBytes+1)); e == nil {
		t.Fatal("oversized database accepted")
	}
	p := owner
	p.Role = "viewer"
	_, e = g.PreviewIPDatabase(p, "db", "Synthetic", "Project authored", nil)
	code(t, e, "forbidden")
	g.ipdbBudget <- struct{}{}
	g.ipdbBudget <- struct{}{}
	_, e = g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", nil)
	code(t, e, "ipdb_busy")
	<-g.ipdbBudget
	<-g.ipdbBudget
	for i := 0; i < cap(g.ipdbReadBudget); i++ {
		g.ipdbReadBudget <- struct{}{}
	}
	_, e = g.QueryIPDatabase(owner, "db", "192.0.2.1")
	code(t, e, "ipdb_busy")
	for len(g.ipdbReadBudget) > 0 {
		<-g.ipdbReadBudget
	}
}

func TestIPDatabaseConfigConflictStorageQuotaAndHardlink(t *testing.T) {
	g := openTest(t)
	raw := syntheticXDB(4, "Synthetic")
	stale, e := g.PreviewIPDatabase(owner, "first", "Synthetic", "Project authored", raw)
	if e != nil {
		t.Fatal(e)
	}
	second, e := g.PreviewIPDatabase(owner, "second", "Synthetic", "Project authored", raw)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, second.ID, "second-key"); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, stale.ID, "stale-key")
	code(t, e, "config_conflict")
	base := filepath.Join(filepath.Dir(g.path), "ipdb")
	// A private hardlink cannot be exposed as database content, even with a known hash.
	original := filepath.Join(base, second.After.Database.SHA256+".xdb")
	if e = os.Link(original, filepath.Join(t.TempDir(), "hardlink")); e != nil {
		t.Fatal(e)
	}
	enabled, e := g.Preview(owner, second.After)
	if e == nil {
		t.Fatal("accepted hardlinked blob", enabled)
	}
}
func TestIPDatabaseStorageEntryQuotaDoesNotCreateThirtyThirdBlob(t *testing.T) {
	g := openTest(t)
	base := filepath.Join(filepath.Dir(g.path), "ipdb")
	os.Mkdir(base, 0700)
	for i := 0; i < 32; i++ {
		if e := os.WriteFile(filepath.Join(base, NewID()), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	plan, e := g.PreviewIPDatabase(owner, "db", "Synthetic", "Project authored", syntheticXDB(4, "safe"))
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(owner, plan.ID, "quota-key")
	if e != nil || job.Status != "failed" {
		t.Fatal(job, e)
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 32 {
		t.Fatal(len(entries), e)
	}
}
func FuzzIPDatabaseParser(f *testing.F) {
	f.Add([]byte("not an XDB"))
	f.Add(syntheticXDB(4, "Synthetic"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > ipdbMaxBytes {
			return
		}
		db, e := parseIPDatabase(b)
		if e != nil {
			return
		}
		for _, ip := range []string{"0.0.0.0", "192.0.2.1", "255.255.255.255", "::", "2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
			db.lookup(netip.MustParseAddr(ip))
		}
	})
}

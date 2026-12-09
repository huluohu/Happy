package dlnaservice

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSearchGrammarIsCaseInsensitiveAndRejectsUnadvertisedProperties(t *testing.T) {
	r := fixtureResource("a", "Alpha & a \"quote\"", "audio/mpeg", "abc")
	for _, tc := range []struct {
		q    string
		want bool
	}{{`dc:title contains "ALPHA"`, true}, {`upnp:class derivedfrom "object.item.audioItem"`, true}, {`upnp:class derivedfrom "object.item.audio"`, false}, {`dc:title doesNotContain "beta"`, true}, {`dc:title exists true`, true}, {`dc:title exists false`, false}, {`dc:title contains "no" or (dc:title = "Alpha & a \"quote\"" and upnp:class != "video")`, true}, {`dc:title > "z"`, false}} {
		p, e := searchPredicate(tc.q)
		if e != nil || p(catalogEntry{title: r.Title, class: mediaMIMEs[r.MIME]}) != tc.want {
			t.Fatalf("%s result %v err %v", tc.q, p, e)
		}
	}
	for _, q := range []string{"", `dc:creator = "private"`, `dc:title contains unquoted`, `dc:title exists "true"`, `dc:title contains "x" trailing`, strings.Repeat("(", 17) + `dc:title = "x"` + strings.Repeat(")", 17), strings.Repeat("x", 4097)} {
		if _, e := searchPredicate(q); e == nil {
			t.Fatalf("invalid query accepted: %s", q)
		}
	}
}
func TestBrowseMetadataPaginationFilterAndQueryFaults(t *testing.T) {
	s, _ := startFixture(t, nil)
	args := func(id, flag, filter, start, count, sort string) string {
		return fmt.Sprintf(`<ObjectID>%s</ObjectID><BrowseFlag>%s</BrowseFlag><Filter>%s</Filter><StartingIndex>%s</StartingIndex><RequestedCount>%s</RequestedCount><SortCriteria>%s</SortCriteria>`, id, flag, filter, start, count, sort)
	}
	for _, tc := range []struct {
		id, flag, filter, start, count, sort, want string
		status                                     int
	}{{"0", "BrowseMetadata", "", "0", "0", "", "&lt;container", 200}, {"a", "BrowseMetadata", "dc:title", "0", "0", "", "&lt;item", 200}, {"a", "BrowseDirectChildren", "*", "0", "0", "", "<TotalMatches>0</TotalMatches>", 200}, {"0", "BrowseDirectChildren", "*", "20", "0", "", "<NumberReturned>0</NumberReturned>", 200}, {"missing", "BrowseMetadata", "*", "0", "0", "", "<errorCode>701</errorCode>", 500}, {"0", "Bad", "*", "0", "0", "", "<errorCode>402</errorCode>", 500}, {"0", "BrowseMetadata", "*", "1", "0", "", "<errorCode>402</errorCode>", 500}, {"0", "BrowseDirectChildren", "*", "0", "0", "+dc:creator", "<errorCode>709</errorCode>", 500}, {"0", "BrowseDirectChildren", "*", "0", "4294967296", "", "<errorCode>402</errorCode>", 500}} {
		code, b := soap(t, s, "content", "Browse", args(tc.id, tc.flag, tc.filter, tc.start, tc.count, tc.sort))
		if code != tc.status || !strings.Contains(b, tc.want) {
			t.Fatalf("%+v: %d %s", tc, code, b)
		}
	}
	code, b := soap(t, s, "content", "Browse", args("a", "BrowseMetadata", "dc:title", "0", "0", ""))
	if code != 200 || strings.Contains(b, "&lt;res ") {
		t.Fatalf("filtered res leaked %d %s", code, b)
	}
	for _, tc := range []struct{ container, query, code string }{{"a", "*", "710"}, {"0", `dc:creator = "private"`, "708"}} {
		code, b := soap(t, s, "content", "Search", `<ContainerID>`+tc.container+`</ContainerID><SearchCriteria>`+tc.query+`</SearchCriteria><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>0</RequestedCount><SortCriteria></SortCriteria>`)
		if code != 500 || !strings.Contains(b, "<errorCode>"+tc.code+"</errorCode>") {
			t.Fatalf("search fault %d %s", code, b)
		}
	}
}
func TestResourceValidatorsAndTLSBoundary(t *testing.T) {
	base := fixtureResource("one", "One", "audio/mpeg", "abc")
	for _, mutate := range []func(*Resource){func(r *Resource) { r.ETag = "missing" }, func(r *Resource) { r.ETag = strings.Repeat("A", 64) }, func(r *Resource) { r.Version = "" }, func(r *Resource) { r.Size = -1 }, func(r *Resource) { r.MIME = "text/html" }, func(r *Resource) { r.Title = "secret\x00" }} {
		r := base
		mutate(&r)
		if _, e := Digest(Snapshot{ApprovalID: "approved", Resources: []Resource{r}}); e == nil {
			t.Fatal("invalid metadata accepted")
		}
	}
	p := fixtureProvider(t)
	d, _ := Digest(p.snap)
	for _, mutate := range []func(*Config){func(c *Config) { c.AdvertiseURL = "https://127.0.0.1:443" }, func(c *Config) { c.SSDP = &SSDPConfig{Listen: "0.0.0.0:1900"} }, func(c *Config) {
		c.SSDP = &SSDPConfig{NotifyTargets: []netip.AddrPort{netip.MustParseAddrPort("239.255.255.250:1900")}}
	}, func(c *Config) { c.Limits.MaxConcurrent = 65 }, func(c *Config) { c.Limits.IdleTimeout = 2 * time.Minute }} {
		cfg := Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned", ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: d}
		mutate(&cfg)
		if s, e := Start(context.Background(), cfg, p); e == nil {
			s.Close(context.Background())
			t.Fatal("unqualified transport or budget accepted")
		}
	}
}
func TestDescriptionSCPDHaveMatchingControlActions(t *testing.T) {
	for _, connection := range []bool{false, true} {
		body := scpd(connection)
		var doc struct {
			Actions []struct {
				Name      string                                      `xml:"name"`
				Arguments []struct{ Name, Direction, Related string } `xml:"argumentList>argument"`
			} `xml:"actionList>action"`
			Variables []struct {
				Name string `xml:"name"`
			} `xml:"serviceStateTable>stateVariable"`
		}
		if e := xml.Unmarshal([]byte(body), &doc); e != nil {
			t.Fatal(e)
		}
		if len(doc.Actions) != len(actions(connection)) {
			t.Fatal("SCPD action set mismatch")
		}
		for _, a := range actions(connection) {
			if !strings.Contains(body, "<name>"+a.name+"</name>") {
				t.Fatal(a.name)
			}
			for _, arg := range a.args {
				if !strings.Contains(body, "<name>"+arg.variable+"</name>") {
					t.Fatal("state variable missing", arg.variable)
				}
			}
		}
	}
}
func TestHTTPConditionalSuffixAndMultiRange(t *testing.T) {
	s, _ := startFixture(t, nil)
	code, h, b := request(t, "GET", s.Address()+"/media/b", "", map[string]string{"Range": "bytes=-3"})
	if code != 206 || b != "789" {
		t.Fatalf("suffix %d %q", code, b)
	}
	etag := h.Get("ETag")
	code, _, b = request(t, "GET", s.Address()+"/media/b", "", map[string]string{"If-None-Match": etag})
	if code != 304 || b != "" {
		t.Fatalf("conditional %d %q", code, b)
	}
	code, _, b = request(t, "GET", s.Address()+"/media/b", "", map[string]string{"Range": "bytes=0-1,8-9"})
	if code != 206 || !strings.Contains(b, "01") || !strings.Contains(b, "89") {
		t.Fatalf("multi %d %q", code, b)
	}
	code, _, _ = request(t, "GET", s.Address()+"/media/b", "", map[string]string{"getcontentFeatures.dlna.org": "2"})
	if code != 400 {
		t.Fatal(code)
	}
	code, _, _ = request(t, "GET", s.Address()+"/media/b", "", map[string]string{"transferMode.dlna.org": "Unknown"})
	if code != 406 {
		t.Fatal(code)
	}
}
func TestContextStopAndPendingSearchAreJoined(t *testing.T) {
	p := fixtureProvider(t)
	d, _ := Digest(p.snap)
	ctx, cancel := context.WithCancel(context.Background())
	s, e := Start(ctx, Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Test", ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: d, SSDP: &SSDPConfig{}}, p)
	if e != nil {
		t.Fatal(e)
	}
	client, e := net.Dial("udp4", s.SSDPAddress())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	_, e = io.WriteString(client, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 5\r\nST: ssdp:all\r\n\r\n")
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	wait := context.Background()
	deadline, c := context.WithTimeout(wait, time.Second)
	defer c()
	if e = s.Close(deadline); e != nil {
		t.Fatal(e)
	}
}

func TestGroupedMediaCatalogBrowsesAndSearchesTheApprovedSnapshot(t *testing.T) {
	s, _ := startFixture(t, func(c *Config) {
		raw, _ := json.Marshal(c)
		raw = append(append(raw[:len(raw)-1], ','), []byte(`"GroupByMediaType":true}`)...)
		if err := json.Unmarshal(raw, c); err != nil {
			t.Fatal("operator could not select grouping", err)
		}
	})
	browse := func(id, flag, start, count, sorter string, want int) string {
		t.Helper()
		code, raw := soap(t, s, "content", "Browse", fmt.Sprintf(`<ObjectID>%s</ObjectID><BrowseFlag>%s</BrowseFlag><Filter>*</Filter><StartingIndex>%s</StartingIndex><RequestedCount>%s</RequestedCount><SortCriteria>%s</SortCriteria>`, id, flag, start, count, sorter))
		if code != want {
			t.Fatalf("Browse %s: %d %s", id, code, raw)
		}
		return raw
	}
	root := browse("0", "BrowseDirectChildren", "0", "1", "+dc:title", 200)
	if !strings.Contains(root, `<NumberReturned>1</NumberReturned>`) ||
		!strings.Contains(root, `<TotalMatches>2</TotalMatches>`) ||
		!strings.Contains(root, `&lt;container id=&#34;group:audio&#34;`) ||
		strings.Contains(root, `&lt;item`) {
		t.Fatal("wrong first page of grouped root", root)
	}
	audio := browse("group:audio", "BrowseDirectChildren", "0", "0", "", 200)
	if !strings.Contains(audio, `id=&#34;a&#34; parentID=&#34;group:audio&#34;`) || strings.Contains(audio, `/media/b`) {
		t.Fatal("audio group contains wrong media", audio)
	}
	album := browse("group:audio", "BrowseMetadata", "0", "0", "", 200)
	if !strings.Contains(album, `parentID=&#34;0&#34;`) || !strings.Contains(album, `childCount=&#34;1&#34;`) {
		t.Fatal("group metadata not rooted correctly", album)
	}
	one := browse("a", "BrowseMetadata", "0", "0", "", 200)
	if !strings.Contains(one, `parentID=&#34;group:audio&#34;`) {
		t.Fatal("direct item metadata differed from Browse", one)
	}
	browse("group:image", "BrowseDirectChildren", "0", "0", "", 500)
	root = browse("0", "BrowseDirectChildren", "1", "1", "+dc:title", 200)
	if !strings.Contains(root, `id=&#34;group:video&#34;`) {
		t.Fatal("second group page missing video", root)
	}
	code, body := soap(t, s, "content", "Search", `<ContainerID>group:video</ContainerID><SearchCriteria>*</SearchCriteria><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>0</RequestedCount><SortCriteria></SortCriteria>`)
	if code != 200 || !strings.Contains(body, `/media/b`) || strings.Contains(body, `/media/a`) {
		t.Fatal("category search escaped its scope", code, body)
	}

	code, body = soap(t, s, "content", "Search", `<ContainerID>0</ContainerID><SearchCriteria>upnp:class = &quot;object.container&quot;</SearchCriteria><Filter>*</Filter><StartingIndex>1</StartingIndex><RequestedCount>1</RequestedCount><SortCriteria>+dc:title</SortCriteria>`)
	if code != 200 || !strings.Contains(body, "<NumberReturned>1</NumberReturned>") || !strings.Contains(body, "<TotalMatches>2</TotalMatches>") || !strings.Contains(body, `id=&#34;group:video&#34; parentID=&#34;0&#34;`) || strings.Contains(body, "/media/") {
		t.Fatal("wrong grouped search page", code, body)
	}
	code, body = soap(t, s, "content", "Search", `<ContainerID>group:video</ContainerID><SearchCriteria>upnp:class = &quot;object.container&quot;</SearchCriteria><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>1</RequestedCount><SortCriteria></SortCriteria>`)
	if code != 200 || !strings.Contains(body, "<TotalMatches>0</TotalMatches>") {
		t.Fatal("category search returned the container itself or another category", code, body)
	}
}

package dlnaservice

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// Run the ContentDirectory SOAP handler only. No socket, media stream,
// native path, real device or callback is needed for catalog queries.
func TestCDSSizeSelection(t *testing.T) {
	p := &testProvider{snap: Snapshot{ApprovalID: "size-fixture", Resources: []Resource{
		fixtureResource("a", "Zulu", "audio/mpeg", "12"),
		fixtureResource("b", "Ten", "audio/mpeg", "0123456789"),
		fixtureResource("c", "Alpha", "audio/mpeg", "34"),
		fixtureResource("z", "Empty", "video/mp4", ""),
	}}}
	d, err := Digest(p.snap)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{GroupByMediaType: true, ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: d}
	idx, err := loadSnapshot(context.Background(), cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits, err = limits(cfg.Limits)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{idx: idx, cfg: cfg, provider: p, address: "http://127.0.0.1:12345"}
	call := func(action, args string, want int) string {
		t.Helper()
		data := `<s:Envelope xmlns:s="` + soapNS + `"><s:Body><u:` + action + ` xmlns:u="` + contentDirectory + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
		req := httptest.NewRequest("POST", "/upnp/control/content", strings.NewReader(data))
		req.Header.Set("Content-Type", "text/xml; charset=utf-8")
		req.Header.Set("SOAPAction", `"`+contentDirectory+"#"+action+`"`)
		w := httptest.NewRecorder()
		s.control(w, req, false)
		if w.Code != want {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for _, act := range []string{"GetSearchCapabilities", "GetSortCapabilities"} {
		if !strings.Contains(call(act, "", 200), "dc:title,upnp:class,res@size") {
			t.Fatal("size not advertised", act)
		}
	}
	for _, tc := range []struct {
		action, container, query, sort, filter string
		offset, count, total                   int
		ids                                    string
	}{
		{"Browse", "group:audio", "", "+res@size,+dc:title", "res@size", 0, 0, 3, "c,a,b"},
		{"Browse", "group:audio", "", "-res@size,+dc:title", "dc:title", 1, 1, 3, "c"},
		{"Search", "0", `res@size >= "+0002" and upnp:class derivedfrom "object.item.audioItem"`, "-res@size,+dc:title,+upnp:class", "res@size", 0, 2, 3, "b,c"},
		{"Search", "group:audio", `res@size < "10"`, "+res@size", "dc:title", 0, 0, 2, "a,c"},
		{"Search", "0", `res@size != "2"`, "+res@size", "res@size", 0, 0, 2, "z,b"},
		{"Search", "0", `res@size = "-0"`, "", "res@size", 0, 0, 1, "z"},
		{"Search", "0", `res@size exists false`, "+dc:title", "*", 0, 0, 2, "group:audio,group:video"},
		{"Search", "0", `res@size exists true`, "-res@size", "dc:title", 0, 0, 4, "b,a,c,z"},
		{"Search", "0", `res@size < "18446744073709551616"`, "+res@size", "dc:title", 0, 0, 4, "z,a,c,b"},
		{"Search", "0", "*", "-res@size,+dc:title", "dc:title", 0, 0, 6, "b,c,a,z,group:audio,group:video"},
	} {
		args := `<ObjectID>` + tc.container + `</ObjectID><BrowseFlag>BrowseDirectChildren</BrowseFlag>`
		if tc.action == "Search" {
			args = `<ContainerID>` + tc.container + `</ContainerID><SearchCriteria>` + esc(tc.query) + `</SearchCriteria>`
		}
		args += fmt.Sprintf(`<Filter>%s</Filter><StartingIndex>%d</StartingIndex><RequestedCount>%d</RequestedCount><SortCriteria>%s</SortCriteria>`, tc.filter, tc.offset, tc.count, tc.sort)
		body := call(tc.action, args, 200)
		var wire struct {
			Data struct {
				Result                       string
				NumberReturned, TotalMatches int
			} `xml:"Body>BrowseResponse"`
			Search struct {
				Result                       string
				NumberReturned, TotalMatches int
			} `xml:"Body>SearchResponse"`
		}
		if err := xml.Unmarshal([]byte(body), &wire); err != nil {
			t.Fatal(err)
		}
		result := wire.Data
		if tc.action == "Search" {
			result = wire.Search
		}
		ids := strings.Split(tc.ids, ",")
		if result.NumberReturned != len(ids) || result.TotalMatches != tc.total {
			t.Fatalf("counts %v: %s", tc, body)
		}
		var didl struct {
			Rows []struct {
				ID  string `xml:"id,attr"`
				Res *struct {
					Size     string `xml:"size,attr"`
					Protocol string `xml:"protocolInfo,attr"`
				} `xml:"res"`
			} `xml:",any"`
		}
		if err := xml.Unmarshal([]byte(result.Result), &didl); err != nil || len(didl.Rows) != len(ids) {
			t.Fatalf("DIDL %v: %s", err, result.Result)
		}
		for i, row := range didl.Rows {
			if row.ID != ids[i] {
				t.Fatalf("order %v: %s", tc, result.Result)
			}
			if tc.filter == "dc:title" && row.Res != nil {
				t.Fatal("sort leaked unrequested metadata")
			}
			if tc.filter == "res@size" && (row.Res == nil || row.Res.Size != fmt.Sprint(idx.byID[row.ID].Size) || row.Res.Protocol == "") {
				t.Fatalf("size %s", result.Result)
			}
		}
	}
	for _, query := range []string{
		`res@size = ""`, `res@size != "-"`, `res@size <= "+"`, `res@size > "1.5"`,
		`res@size < "2 KB"`, `res@size = " 2"`, `res@size = "٢"`, `res@size >= "--2"`,
		`res@size = "1e2"`, `res@size contains "2"`, `res@size doesNotContain "5"`,
		`res@size derivedfrom "10"`, `res@size exists "true"`,
	} {
		args := `<ContainerID>0</ContainerID><SearchCriteria>` + esc(query) + `</SearchCriteria><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>0</RequestedCount><SortCriteria></SortCriteria>`
		if !strings.Contains(call("Search", args, 500), "<errorCode>708</errorCode>") {
			t.Errorf("unsupported size expression did not return 708: %s", query)
		}
	}
	if _, e := sorter("+res@size,-res@size"); e == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, e := searchPredicate("res@size > 2"); e == nil {
		t.Fatal("unquoted value accepted")
	}
	if p.opened != 0 {
		t.Fatal("catalog query opened media")
	}
	p.snap.Resources[0].Size++
	if _, err := loadSnapshot(context.Background(), cfg, p); err == nil {
		t.Fatal("changed manifest admitted")
	}
}

func TestCDSSizePreservesTextComparison(t *testing.T) {
	for _, tc := range []struct {
		query, text string
		want        bool
	}{
		{`dc:title < "2"`, "10", true},
		{`dc:title = "1"`, "01", false},
		{`dc:title = "MIXED 01"`, "Mixed 01", true},
		{`upnp:class != "1"`, "01", true},
		{`upnp:class derivedfrom "OBJECT.ITEM"`, "object.item.audioItem", true},
		{`res@size = "+0002"`, "", true},
		{`res@size > "-18446744073709551616"`, "", true},
		{`res@size < "-1"`, "", false},
		{`res@size <= "2"`, "", true},
		{`res@size > "2"`, "", false},
	} {
		f, err := searchPredicate(tc.query)
		row := catalogEntry{title: tc.text, class: tc.text, resource: Resource{Size: 2}}
		if err != nil || f(row) != tc.want {
			t.Errorf("%s on %q: want %t, error %v", tc.query, tc.text, tc.want, err)
		}
	}
}

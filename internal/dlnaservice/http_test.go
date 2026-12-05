package dlnaservice

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func startFixture(t *testing.T, mutate func(*Config)) (*Service, *testProvider) {
	t.Helper()
	p := fixtureProvider(t)
	d, e := Digest(p.snap)
	if e != nil {
		t.Fatal(e)
	}
	c := Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned & Media", HTTPListen: "127.0.0.1:0", ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: d}
	if mutate != nil {
		mutate(&c)
	}
	s, e := Start(context.Background(), c, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		defer c()
		if e := s.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	return s, p
}
func request(t *testing.T, method, url, body string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	r, e := http.NewRequest(method, url, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal(e)
	}
	return resp.StatusCode, resp.Header, string(b)
}
func soap(t *testing.T, s *Service, service, action, args string) (int, string) {
	t.Helper()
	url := s.Address() + "/upnp/control/" + service
	urn := contentDirectory
	if service == "connection" {
		urn = connectionManager
	}
	body := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + ` xmlns:u="` + urn + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	code, _, b := request(t, "POST", url, body, map[string]string{"SOAPAction": `"` + urn + `#` + action + `"`, "Content-Type": "text/xml; charset=utf-8"})
	return code, b
}
func TestRealHTTPDescriptionBrowseSearchAndRange(t *testing.T) {
	s, p := startFixture(t, nil)
	code, _, body := request(t, "GET", s.Address()+"/description.xml", "", nil)
	if code != 200 || !strings.Contains(body, "MediaServer:1") || !strings.Contains(body, "Owned &amp; Media") {
		t.Fatalf("description %d %s", code, body)
	}
	for _, service := range []string{"content", "connection"} {
		code, _, body = request(t, "GET", s.Address()+"/upnp/"+service+".xml", "", nil)
		if code != 200 || !strings.Contains(body, "serviceStateTable") {
			t.Fatalf("SCPD %d %s", code, body)
		}
	}
	args := `<ObjectID>0</ObjectID><BrowseFlag>BrowseDirectChildren</BrowseFlag><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>1</RequestedCount><SortCriteria>+dc:title</SortCriteria>`
	code, body = soap(t, s, "content", "Browse", args)
	if code != 200 || !strings.Contains(body, "<NumberReturned>1</NumberReturned>") || !strings.Contains(body, "<TotalMatches>2</TotalMatches>") {
		t.Fatalf("browse %d %s", code, body)
	}
	var env struct {
		Body struct {
			Response struct {
				Result string `xml:"Result"`
			} `xml:"BrowseResponse"`
		} `xml:"Body"`
	}
	if e := xml.Unmarshal([]byte(body), &env); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(env.Body.Response.Result, "A &amp; Audio") || !strings.Contains(env.Body.Response.Result, s.Address()+"/media/a") {
		t.Fatal(env.Body.Response.Result)
	}
	code, body = soap(t, s, "content", "Search", `<ContainerID>0</ContainerID><SearchCriteria>dc:title contains "Audio" and upnp:class derivedfrom "object.item.audioItem"</SearchCriteria><Filter>dc:title,res</Filter><StartingIndex>0</StartingIndex><RequestedCount>0</RequestedCount><SortCriteria></SortCriteria>`)
	if code != 200 || !strings.Contains(body, "<TotalMatches>1</TotalMatches>") {
		t.Fatalf("search %d %s", code, body)
	}
	code, h, body := request(t, "GET", s.Address()+"/media/b", "", map[string]string{"Range": "bytes=2-5", "getcontentFeatures.dlna.org": "1"})
	if code != 206 || body != "2345" || h.Get("Content-Range") != "bytes 2-5/10" || h.Get("contentFeatures.dlna.org") == "" {
		t.Fatalf("range %d %v %q", code, h, body)
	}
	code, h, body = request(t, "HEAD", s.Address()+"/media/b", "", nil)
	if code != 200 || body != "" || h.Get("Content-Length") != "10" {
		t.Fatalf("HEAD %d %v %q", code, h, body)
	}
	code, _, _ = request(t, "GET", s.Address()+"/media/b", "", map[string]string{"Range": "bytes=20-"})
	if code != 416 {
		t.Fatal(code)
	}
	code, _, _ = request(t, "GET", s.Address()+"/media/missing", "", nil)
	if code != 404 {
		t.Fatal(code)
	}
	code, _, _ = request(t, "POST", s.Address()+"/media/b", "", nil)
	if code != 405 {
		t.Fatal(code)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.opened != p.closed || p.opened < 2 {
		t.Fatalf("readers opened %d closed %d", p.opened, p.closed)
	}
}
func TestSOAPActionsFaultsAndExposureBoundary(t *testing.T) {
	s, _ := startFixture(t, nil)
	for _, tc := range []struct {
		service, action, args, want string
		code                        int
	}{{"content", "GetSystemUpdateID", "", "<Id>", 200}, {"content", "GetSearchCapabilities", "", "dc:title,upnp:class", 200}, {"content", "GetSortCapabilities", "", "dc:title,upnp:class", 200}, {"connection", "GetProtocolInfo", "", "http-get:*:audio/mpeg:*", 200}, {"connection", "GetCurrentConnectionIDs", "", "<ConnectionIDs>0</ConnectionIDs>", 200}, {"connection", "GetCurrentConnectionInfo", "<ConnectionID>0</ConnectionID>", "<Direction>Output</Direction>", 200}, {"connection", "GetCurrentConnectionInfo", "<ConnectionID>9</ConnectionID>", "<errorCode>706</errorCode>", 500}, {"content", "CreateObject", "", "<errorCode>401</errorCode>", 500}, {"content", "Browse", "<ObjectID>0</ObjectID>", "<errorCode>402</errorCode>", 500}} {
		code, body := soap(t, s, tc.service, tc.action, tc.args)
		if code != tc.code || !strings.Contains(body, tc.want) {
			t.Fatalf("%s %s %d %s", tc.service, tc.action, code, body)
		}
	}
	code, _, body := request(t, "POST", s.Address()+"/upnp/control/content", `<!DOCTYPE secret [<!ENTITY x SYSTEM "file:///etc/passwd">]><x/>`, map[string]string{"SOAPAction": `"` + contentDirectory + `#Browse"`})
	if code != 500 || strings.Contains(body, "root:") {
		t.Fatalf("DTD %d %s", code, body)
	}
	code, _, _ = request(t, "SUBSCRIBE", s.Address()+"/upnp/event/content", "", nil)
	if code != 501 {
		t.Fatalf("event not falsely supported: %d", code)
	}
	for _, mutate := range []func(*Config){func(c *Config) { c.HTTPListen = "0.0.0.0:0" }, func(c *Config) { c.AdvertiseURL = "http://example.com" }, func(c *Config) { c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }} {
		p := fixtureProvider(t)
		d, _ := Digest(p.snap)
		cfg := Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Test", HTTPListen: "127.0.0.1:0", ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: d}
		mutate(&cfg)
		if x, e := Start(context.Background(), cfg, p); e == nil {
			x.Close(context.Background())
			t.Fatal("unapproved exposure accepted")
		}
	}
}

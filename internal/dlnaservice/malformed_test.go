package dlnaservice

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSOAPByteBudgetDuplicateHeadersAndInvalidContentType(t *testing.T) {
	s, _ := startFixture(t, func(c *Config) { c.Limits.MaxSOAPBytes = 1024 })
	url := s.Address() + "/upnp/control/content"
	body := `<s:Envelope xmlns:s="` + soapNS + `"><s:Body><u:GetSystemUpdateID xmlns:u="` + contentDirectory + `"/></s:Body></s:Envelope>`
	for _, tc := range []struct {
		mime      string
		duplicate bool
		payload   string
	}{{"application/json", false, body}, {"text/xml", true, body}, {"text/xml", false, strings.Repeat(" ", 1025) + body}} {
		r, _ := http.NewRequest("POST", url, strings.NewReader(tc.payload))
		r.Header.Set("Content-Type", tc.mime)
		r.Header.Set("SOAPAction", `"`+contentDirectory+`#GetSystemUpdateID"`)
		if tc.duplicate {
			r.Header.Add("SOAPAction", `"`+contentDirectory+`#GetSystemUpdateID"`)
		}
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 500 || !strings.Contains(string(b), "<errorCode>402</errorCode>") {
			t.Fatalf("bad control input accepted: %+v %d %s", tc, resp.StatusCode, b)
		}
	}
}
func TestXMLIllegalMetadataRejected(t *testing.T) {
	r := fixtureResource("one", "One", "audio/mpeg", "data")
	for _, title := range []string{"bad\ufffe", "bad\uffff"} {
		r.Title = title
		if _, e := Digest(Snapshot{ApprovalID: "approved", Resources: []Resource{r}}); e == nil {
			t.Fatalf("illegal XML title accepted %q", title)
		}
	}
}
func TestConcurrentRangeStreamingUsesIndependentCursors(t *testing.T) {
	s, p := startFixture(t, nil)
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("GET", s.Address()+"/media/b", nil)
			req.Header.Set("Range", "bytes=3-7")
			resp, e := http.DefaultClient.Do(req)
			if e != nil {
				errs <- e.Error()
				return
			}
			b, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			if e != nil || resp.StatusCode != 206 || string(b) != "34567" {
				errs <- "independent range failed"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.opened != 8 || p.closed != 8 {
		t.Fatalf("open/close %d/%d", p.opened, p.closed)
	}
}

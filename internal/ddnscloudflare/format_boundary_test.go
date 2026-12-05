package ddnscloudflare

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestIndependentFormattingBoundaries(t *testing.T) {
	const secret = "synthetic-copy-boundary-sentinel"
	c, err := New(secret)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	var nilClient *Client
	values := []any{c, *c, nilClient, []Client{*c}, []*Client{c, nilClient}, map[string]Client{"client": *c}, struct{ Client Client }{*c}, struct{ Client *Client }{c}}
	for i, v := range values {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			result := fmt.Sprintf(format, v)
			if strings.Contains(result, secret) || strings.Contains(result, "PANIC=") {
				t.Errorf("unsafe formatting case %d format %s", i, format)
			}
		}
		result, err := json.Marshal(v)
		if err != nil || strings.Contains(string(result), secret) {
			t.Errorf("unsafe JSON case %d", i)
		}
	}
}

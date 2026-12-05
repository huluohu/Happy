package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWebDAVPolicyStrictOwnedResourceBoundary(t *testing.T) {
	good := `{"version":"private-dav-v1","resourceID":"dav-0123456789abcdef0123456789abcdef","maxRequestBytes":1048576,"requestTimeoutSeconds":120}`
	var p WebDAVPolicy
	if err := json.Unmarshal([]byte(good), &p); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(good, `"version"`, `"Version"`, 1),
		strings.Replace(good, `"maxRequestBytes":1048576`, `"maxRequestBytes":null`, 1),
		strings.Replace(good, `"maxRequestBytes":1048576`, `"maxRequestBytes":0`, 1),
		strings.Replace(good, `"requestTimeoutSeconds":120`, `"requestTimeoutSeconds":3601`, 1),
		strings.Replace(good, `dav-0123456789abcdef0123456789abcdef`, `/tmp/private`, 1),
		strings.Replace(good, `dav-0123456789abcdef0123456789abcdef`, `dav-0123456789abcdef0123456789abcdeF`, 1),
		strings.Replace(good, `"version":"private-dav-v1",`, ``, 1),
		strings.Replace(good, `"version":"private-dav-v1"`, `"version":"private-dav-v1","version":"private-dav-v1"`, 1),
		strings.TrimSuffix(good, `}`) + `,"root":"/tmp"}`,
	} {
		if err := json.Unmarshal([]byte(raw), &p); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

package core

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOIDCPrivateCredentialFileOwnershipAndClear(t *testing.T) {
	dir := localPrivateDir(t)
	path := filepath.Join(dir, "oidc-secrets.json")
	secret := []byte("synthetic-owned-client-secret")
	raw := `{"version":1,"providers":{"owned":{"clientSecret":"` + base64.StdEncoding.EncodeToString(secret) + `"}}}`
	if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := LoadOIDCCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	a, e := c.ResolveOIDCSecret(context.Background(), "owned")
	if e != nil || string(a) != string(secret) {
		t.Fatal("resolve")
	}
	clear(a)
	b, e := c.ResolveOIDCSecret(context.Background(), "owned")
	if e != nil || string(b) != string(secret) {
		t.Fatal("borrowed mutable secret")
	}
	clear(b)
	if strings.Contains(fmt.Sprintf("%+v", c), string(secret)) {
		t.Fatal("fmt exposed secret")
	}
	if _, e = c.ResolveOIDCSecret(context.Background(), "absent"); e == nil {
		t.Fatal("unknown provider")
	}
	c.Close()
	if _, e = c.ResolveOIDCSecret(context.Background(), "owned"); e == nil {
		t.Fatal("closed secret revived")
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadOIDCCredentials(path); e == nil {
		t.Fatal("public secret file accepted")
	}
}
func TestOIDCPrivateCredentialCodecRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{`{"version":1,"providers":{"owned":{"clientSecret":[120]}}}`, `{"version":1,"providers":{"a":{"clientSecret":"eA=="},"a":{"clientSecret":"eQ=="}}}`, `{"Version":1,"providers":{}}`, `{"version":1,"providers":{"a":{"ClientSecret":"eA=="}}}`, `{"version":1,"providers":{"a":{"clientSecret":null}}}`, `{"version":1,"providers":{"a":{"clientSecret":""}}}`, `{"version":1,"providers":{}}`, `{"version":1,"providers":{"a":{"clientSecret":"eA=="}}} {}`} {
		if c, e := parseOIDCCredentials([]byte(raw)); e == nil {
			c.Close()
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestOIDCPrivateCredentialCancelledAndConcurrentClose(t *testing.T) {
	c, e := parseOIDCCredentials([]byte(`{"version":1,"providers":{"owned":{"clientSecret":"eA=="}}}`))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := c.ResolveOIDCSecret(ctx, "owned"); e == nil {
		t.Fatal("cancelled context resolved")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			v, e := c.ResolveOIDCSecret(context.Background(), "owned")
			if e == nil && string(v) != "x" {
				t.Error("partial secret")
			}
			clear(v)
		}
	}()
	c.Close()
	<-done
	c.Close()
	if _, e := c.ResolveOIDCSecret(context.Background(), "owned"); e == nil {
		t.Fatal("closed resolver revived")
	}
}

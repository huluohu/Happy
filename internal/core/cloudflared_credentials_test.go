package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const cloudflaredSyntheticTunnel = "4e222215-c633-4a5e-83e4-a193c639c44f"

func cloudflaredSyntheticDocument(id string) []byte {
	return []byte(`{"AccountTag":"` + strings.Repeat("a", 32) + `","TunnelSecret":"` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))) + `","TunnelID":"` + id + `"}`)
}
func TestCloudflaredCredentialsPrivateSnapshotAndNoOutput(t *testing.T) {
	dir := localPrivateDir(t)
	path := filepath.Join(dir, "named-tunnel.json")
	raw := cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := LoadCloudflaredCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	doc, e := c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel)
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]json.RawMessage
	if e = json.Unmarshal(doc, &v); e != nil || len(v) != 3 {
		t.Fatal("not official credential shape", e)
	}
	clear(doc)
	next, e := c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel)
	if e != nil || !strings.Contains(string(next), `"TunnelID":"`+cloudflaredSyntheticTunnel+`"`) {
		t.Fatal("borrowed mutable data", e)
	}
	clear(next)
	encoded, e := json.Marshal(c)
	if e != nil || string(encoded) != "{}" {
		t.Fatal("secret JSON projection", e)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		shown := fmt.Sprintf(format, c)
		for _, secret := range []string{strings.Repeat("a", 32), strings.Repeat("x", 32), base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))), path} {
			if strings.Contains(shown, secret) {
				t.Fatal("private snapshot formatted secret")
			}
		}
	}
	if _, e = c.ResolveCloudflaredCredential(context.Background(), "foreign-id"); e == nil {
		t.Fatal("unbound tunnel resolved")
	}
	if e = os.WriteFile(path, []byte(`{}`), 0600); e != nil {
		t.Fatal(e)
	}
	doc, e = c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel)
	if e != nil {
		t.Fatal("snapshot reopened changing file", e)
	}
	clear(doc)
	c.Close()
	if _, e = c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel); e == nil {
		t.Fatal("closed snapshot reused")
	}
}
func TestCloudflaredCredentialsStrictVendorDocumentAndCustody(t *testing.T) {
	good := string(cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel))
	secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	invalid := []string{`{}`, `null`, good + `{}`, strings.Replace(good, `"AccountTag"`, `"accountTag"`, 1), strings.Replace(good, `{`, `{"AccountTag":"`+strings.Repeat("b", 32)+`",`, 1), strings.Replace(good, `"TunnelSecret":"`+secret+`"`, `"TunnelSecret":[120]`, 1), strings.Replace(good, secret, strings.TrimRight(secret, "="), 1), strings.Replace(good, secret, strings.Replace(secret, "=", "\n=", 1), 1), strings.Replace(good, cloudflaredSyntheticTunnel, strings.ToUpper(cloudflaredSyntheticTunnel), 1), strings.Replace(good, cloudflaredSyntheticTunnel, "00000000-0000-0000-0000-000000000000", 1), strings.TrimSuffix(good, "}") + `,"Endpoint":"private-endpoint"}`, strings.TrimSuffix(good, "}") + `,"Endpoint":null}`, strings.TrimSuffix(good, "}") + `,"Token":"unrequested"}`}
	for i, raw := range invalid {
		dir := localPrivateDir(t)
		path := filepath.Join(dir, "synthetic.json")
		if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		c, e := LoadCloudflaredCredentials(path)
		if e == nil {
			c.Close()
			t.Fatalf("invalid vendor input %d admitted", i)
		}
	}
	dir := localPrivateDir(t)
	path := filepath.Join(dir, "credential.json")
	if e := os.WriteFile(path, []byte(good), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadCloudflaredCredentials(path); e == nil {
		c.Close()
		t.Fatal("public file accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir, "alias.json")
	if e := os.Symlink(path, alias); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadCloudflaredCredentials(alias); e == nil {
		c.Close()
		t.Fatal("symlink accepted")
	}
	if c, e := LoadCloudflaredCredentials(path, path); e == nil {
		c.Close()
		t.Fatal("duplicate tunnel shadowed snapshot")
	}
	if c, e := LoadCloudflaredCredentials(append([]string{path}, make([]string, 16)...)...); e == nil {
		c.Close()
		t.Fatal("unbounded files")
	}
}
func TestCloudflaredCredentialsConcurrentCloseAndCanceledRead(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "credential.json")
	if e := os.WriteFile(path, cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := LoadCloudflaredCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = c.ResolveCloudflaredCredential(canceled, cloudflaredSyntheticTunnel); e == nil {
		t.Fatal("canceled caller received secret")
	}
	var workers sync.WaitGroup
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 8; j++ {
				raw, _ := c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel)
				clear(raw)
			}
		}()
	}
	c.Close()
	workers.Wait()
	if _, e = c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel); e == nil {
		t.Fatal("closed snapshot revived")
	}
}

func TestCloudflaredCredentialsRejectsMissingNullAndSizeBounds(t *testing.T) {
	good := cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel)
	for _, key := range []string{"AccountTag", "TunnelSecret", "TunnelID"} {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null"), json.RawMessage("0"), json.RawMessage(`""`)} {
			var fields map[string]json.RawMessage
			if e := json.Unmarshal(good, &fields); e != nil {
				t.Fatal(e)
			}
			if replacement == nil {
				delete(fields, key)
			} else {
				fields[key] = replacement
			}
			raw, e := json.Marshal(fields)
			if e != nil {
				t.Fatal(e)
			}
			if _, doc, e := parseCloudflaredCredential(raw); e == nil {
				clear(doc)
				t.Fatalf("%s invalid value admitted", key)
			}
		}
	}
	for _, n := range []int{0, 1, 31, 33, 4096} {
		var fields map[string]json.RawMessage
		if e := json.Unmarshal(good, &fields); e != nil {
			t.Fatal(e)
		}
		fields["TunnelSecret"], _ = json.Marshal(base64.StdEncoding.EncodeToString(make([]byte, n)))
		raw, _ := json.Marshal(fields)
		if _, doc, e := parseCloudflaredCredential(raw); e == nil {
			clear(doc)
			t.Fatalf("secret length %d admitted", n)
		}
	}
	if c, e := LoadCloudflaredCredentials(); e == nil {
		c.Close()
		t.Fatal("missing explicit files admitted")
	}
	path := filepath.Join(localPrivateDir(t), "oversized.json")
	if e := os.WriteFile(path, append(good, make([]byte, 16<<10)...), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadCloudflaredCredentials(path); e == nil {
		c.Close()
		t.Fatal("oversized private file admitted")
	}
	var c *CloudflaredCredentials
	if _, e := c.ResolveCloudflaredCredential(context.Background(), cloudflaredSyntheticTunnel); e == nil {
		t.Fatal("nil resolver admitted")
	}
	c.Close()
	raw := append(append([]byte(nil), good[:len(good)-1]...), []byte(`,"Endpoint":""}`)...)
	id, doc, e := parseCloudflaredCredential(raw)
	if e != nil || id != cloudflaredSyntheticTunnel {
		t.Fatal("official empty endpoint compatibility", e)
	}
	defer clear(doc)
	if strings.Contains(string(doc), "Endpoint") {
		t.Fatal("unneeded endpoint carried into sealed document")
	}
}

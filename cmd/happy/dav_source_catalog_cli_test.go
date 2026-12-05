package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/core"
)

func TestDAVSourceCatalogOfflineSwitchAddAndForget(t *testing.T) {
	var seen atomic.Int32
	file := []byte{0, 0x2f, 0xff, 2, 4}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/second/archive.bin" {
			t.Errorf("unexpected WebDAV request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if user, password, ok := r.BasicAuth(); !ok || user != "fixture-reader" || password != "fixture-only" {
			t.Error("download did not use the new credential binding")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(file)
	}))
	defer upstream.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "upstream.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	previousCA := filepath.Join(dir, "previous.pem")
	previousDER := reloadCA(t, 4101).der
	if err := os.WriteFile(previousCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: previousDER}), 0600); err != nil {
		t.Fatal(err)
	}
	const listen = "127.0.0.1:1"
	base := []string{"--data=" + dir, "--listen=" + listen}
	binary := os.Getenv("HAPPY_DAV_CATALOG_WITNESS_BINARY")
	run := func(extra ...string) ([]byte, error) {
		args := append(append([]string{}, base...), extra...)
		if binary != "" {
			cmd := exec.CommandContext(t.Context(), binary, append([]string{davSourceCatalogCommand}, args...)...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				for _, failure := range []error{errDAVSourceCatalogUsage, core.ErrNativeDAVCatalogChanged, core.ErrNativeDAVCatalogConflict} {
					if strings.HasSuffix(strings.TrimSpace(stderr.String()), failure.Error()) {
						return out, failure
					}
				}
				t.Logf("command failed: %v %s", err, stderr.String())
			}
			return out, err
		}
		var out bytes.Buffer
		err := runDAVSourceCatalogCLI(args, &out)
		return out.Bytes(), err
	}
	type result struct {
		Active, Digest string
		Sources        []struct{ ID, Collection string }
	}
	read := func() result {
		t.Helper()
		raw, err := run()
		var r result
		if err != nil || json.Unmarshal(raw, &r) != nil || bytes.Contains(raw, []byte("ca_der")) ||
			bytes.Contains(raw, []byte("password")) || len(r.Digest) != 64 {
			t.Fatalf("invalid catalog metadata: %s, %v", raw, err)
		}
		return r
	}
	reject := func(want error, args ...string) {
		t.Helper()
		out, err := run(args...)
		if !errors.Is(err, want) || len(out) != 0 {
			t.Fatalf("expected %v, got %v %q with %v", want, err, out, args)
		}
	}
	if z := read(); z.Active != "" || len(z.Sources) != 0 {
		t.Fatal("empty catalog unexpectedly acquired a source")
	}
	reject(errDAVSourceCatalogUsage, "--select=dav-"+strings.Repeat("a", 32))
	reject(errDAVSourceCatalogUsage, "--listen="+listen)
	reject(errDAVSourceCatalogUsage, "--expect="+strings.Repeat("f", 64))
	first, second := upstream.URL+"/first/", upstream.URL+"/second/"
	if err := runDAVSourceRegister(append(append([]string{}, base...), "--collection="+first, "--ca="+ca), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	a := read()
	if len(a.Sources) != 1 || a.Active != a.Sources[0].ID || a.Sources[0].Collection != first {
		t.Fatal("legacy registered source not visible")
	}
	if raw, err := run("--add="+second, "--ca="+previousCA, "--expect="+a.Digest); err != nil ||
		!bytes.Contains(raw, []byte(`"action":"add"`)) || !bytes.Contains(raw, []byte(`"restartRequired":true`)) {
		t.Fatal("append did not report an offline mutation", string(raw), err)
	}
	b := read()
	if len(b.Sources) != 2 || b.Active != a.Active || b.Digest == a.Digest {
		t.Fatal("adding should not select or reuse the old digest")
	}
	var next string
	for _, row := range b.Sources {
		if row.Collection == second {
			next = row.ID
		}
	}
	if next == "" || next == b.Active {
		t.Fatal("second source missing")
	}
	reject(core.ErrNativeDAVCatalogChanged, "--select="+next, "--expect="+a.Digest)
	if _, err := run("--select="+next, "--expect="+b.Digest); err != nil {
		t.Fatal(err)
	}
	c := read()
	if c.Active != next {
		t.Fatal("new default source was not committed")
	}
	reject(core.ErrNativeDAVCatalogChanged, "--rotate-ca="+next, "--ca="+ca, "--expect="+b.Digest)
	reject(errDAVSourceCatalogUsage, "--rotate-ca="+next, "--ca="+ca, "--private-lan", "--expect="+c.Digest)
	reject(core.ErrNativeDAVCatalogChanged, "--plan-ca="+next, "--ca="+ca, "--expect="+b.Digest)
	rawPlan, err := run("--plan-ca="+next, "--ca="+ca, "--expect="+c.Digest)
	var plan struct {
		PreviousSourceID, SourceID, CASHA256 string
		Applied                              bool
	}
	expectedCA := sha256.Sum256(upstream.Certificate().Raw)
	if err != nil || json.Unmarshal(rawPlan, &plan) != nil || plan.Applied ||
		!bytes.Contains(rawPlan, []byte(`"applied":false`)) ||
		plan.PreviousSourceID != next || plan.SourceID == next || plan.SourceID == "" ||
		plan.CASHA256 != hex.EncodeToString(expectedCA[:]) || read().Digest != c.Digest || seen.Load() != 0 {
		t.Fatalf("offline rotation plan: %s %v", rawPlan, err)
	}
	credentials := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	newCredential := func(name string, der []byte) string {
		t.Helper()
		sum := sha256.Sum256(der)
		raw, err := json.Marshal(map[string]string{
			"endpoint": second, "caSHA256": hex.EncodeToString(sum[:]),
			"username": "fixture-reader", "password": "fixture-only",
		})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(credentials, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	oldCredential := newCredential(next+".json", previousDER)
	newCredential(plan.SourceID+".json", upstream.Certificate().Raw)
	reject(core.ErrNativeDAVCatalogConflict, "--rotate-ca="+next, "--ca="+ca, "--expect="+c.Digest, "--expect-ca="+strings.Repeat("f", 64))
	rawRotation, err := run("--rotate-ca="+next, "--ca="+ca, "--expect="+c.Digest, "--expect-ca="+plan.CASHA256)
	var rotated struct {
		Action, SourceID, PreviousSourceID, Active string
		RestartRequired                            bool
	}
	if err != nil || json.Unmarshal(rawRotation, &rotated) != nil ||
		rotated.Action != "rotate-ca" || rotated.PreviousSourceID != next ||
		rotated.SourceID != plan.SourceID || rotated.SourceID == next || rotated.Active != rotated.SourceID ||
		!rotated.RestartRequired {
		t.Fatalf("trust rotation receipt: %s, %v", rawRotation, err)
	}
	oldID := next
	next = rotated.SourceID
	c = read()
	if c.Active != next || len(c.Sources) != 2 {
		t.Fatalf("rotation changed unrelated registration or default: %+v", c)
	}
	for _, src := range c.Sources {
		if src.ID == oldID {
			t.Fatal("old trust identity survived replacement")
		}
	}
	reject(core.ErrNativeDAVCatalogConflict, "--rotate-ca="+next, "--ca="+ca, "--expect="+c.Digest)
	if read().Digest != c.Digest {
		t.Fatal("a rejected rotation mutated the registry")
	}

	reject(core.ErrNativeDAVCatalogConflict, "--forget="+next, "--expect="+c.Digest)
	if _, err := run("--forget="+a.Active, "--expect="+c.Digest); err != nil {
		t.Fatal(err)
	}
	d := read()
	if d.Active != next || len(d.Sources) != 1 || d.Sources[0].Collection != second || d.Digest == c.Digest {
		t.Fatal("forget changed the wrong selection")
	}
	if got, _, _, _, err := readRegisteredDAVSelection(dir, "1", ""); err != nil || got != second {
		t.Fatal("default CLI consumers did not adopt durable selection", got, err)
	}
	reject(errDAVSourceCatalogUsage, "--select="+next, "--forget="+next, "--expect="+d.Digest)
	reject(errDAVSourceCatalogUsage, "--forget="+next, "--ca="+ca, "--expect="+d.Digest)
	if seen.Load() != 0 {
		t.Fatalf("offline operations contacted upstream %d times", seen.Load())
	}
	dest := filepath.Join(dir, "archive.bin")
	digest := sha256.Sum256(file)
	args := []string{"--registered-data=" + dir, "--listen=" + listen, "--file=archive.bin",
		"--sha256=" + hex.EncodeToString(digest[:]), "--output=" + dest}
	fetch := func(option string) ([]byte, error) {
		options := append(append([]string(nil), args...), option)
		if binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{davSourceFetchCommand}, options...)...).CombinedOutput()
		}
		var receipt bytes.Buffer
		err := runDAVSourceFetch(t.Context(), options, &receipt)
		return receipt.Bytes(), err
	}
	if receipt, err := fetch("--credential=" + oldCredential); err == nil || seen.Load() != 0 {
		t.Fatalf("an old credential binding was used over the wire: %q %v", receipt, err)
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected credential published a destination: %v", err)
	}
	receipt, err := fetch("--credential-dir=" + credentials)
	raw, readErr := os.ReadFile(dest)
	if err != nil || readErr != nil || !bytes.Equal(raw, file) || seen.Load() != 1 {
		t.Fatalf("selected source did not deliver exactly one exact file: %s %v %v", receipt, err, readErr)
	}
	t.Log("offline preview and rotation sent zero requests; a separate HTTPS download used the pre-positioned new credential and read exact bytes")
}

func TestDAVSourceCatalogRebindsOnlyPinnedPrivateIP(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	der := reloadCA(t, 4219).der
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	const endpoint, oldIP, newIP = "https://nas.private.test:443/archives/", "192.168.12.36", "192.168.12.37"
	const listen = "127.0.0.1:1"
	base := []string{"--data=" + dir, "--listen=" + listen}
	binary := os.Getenv("HAPPY_DAV_CATALOG_WITNESS_BINARY")
	run := func(extra ...string) ([]byte, error) {
		args := append(append([]string{}, base...), extra...)
		if binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{davSourceCatalogCommand}, args...)...).Output()
		}
		var out bytes.Buffer
		err := runDAVSourceCatalogCLI(args, &out)
		return out.Bytes(), err
	}
	reject := func(extra ...string) {
		t.Helper()
		if raw, err := run(extra...); err == nil || len(raw) != 0 {
			t.Fatalf("rebind should reject: %v, got %s (%v)", extra, raw, err)
		}
	}
	book := func() (core.NativeDAVCatalog, string) {
		t.Helper()
		registrar, err := core.OpenNativeDAVRegistry(dir, "1")
		if err != nil {
			t.Fatal(err)
		}
		b, d, err := registrar.Catalog()
		if err != nil {
			t.Fatal(err)
		}
		return b, hex.EncodeToString(d[:])
	}
	if err := runDAVSourceRegister(append(append([]string{}, base...), "--collection="+endpoint, "--ca="+ca,
		"--private-lan", "--private-ip="+oldIP), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	first, digest := book()
	if _, err := run("--add=https://127.0.0.1:20443/other/", "--ca="+ca, "--expect="+digest); err != nil {
		t.Fatal(err)
	}
	before, fresh := book()
	old := first.Active
	ip := "--private-ip=" + newIP
	plan, apply := "--plan-ip="+old, "--rebind-ip="+old
	reject(plan, ip, "--expect="+digest)
	reject(plan, "--private-ip="+oldIP, "--expect="+fresh)
	for _, unrelated := range before.Sources {
		if unrelated.ID != old {
			reject("--plan-ip="+unrelated.ID, ip, "--expect="+fresh)
		}
	}
	for _, invalid := range []string{"8.8.8.8", "127.0.0.1", "169.254.1.2", "192.168.012.37", "fd00::1"} {
		reject(plan, "--private-ip="+invalid, "--expect="+fresh)
	}
	reject(apply, ip, "--expect="+fresh)
	reject(plan, ip, "--ca="+ca, "--expect="+fresh)
	raw, err := run(plan, ip, "--expect="+fresh)
	var proposed struct {
		PreviousSourceID, SourceID, Collection, PreviousPrivateIP, PrivateIP, CASHA256 string
		Applied                                                                        bool
	}
	caHash := sha256.Sum256(der)
	if err != nil || json.Unmarshal(raw, &proposed) != nil || proposed.Applied || proposed.CASHA256 != hex.EncodeToString(caHash[:]) ||
		proposed.PreviousSourceID != old || proposed.SourceID == old || proposed.SourceID == "" ||
		proposed.Collection != endpoint || proposed.PreviousPrivateIP != oldIP || proposed.PrivateIP != newIP {
		t.Fatalf("plan did not show the exact replacement: %s %v", raw, err)
	}
	if _, unchanged := book(); unchanged != fresh {
		t.Fatal("preview mutated the catalog")
	}
	credentialRoot := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(credentialRoot, 0700); err != nil {
		t.Fatal(err)
	}
	writeSlot := func(id, ip string) string {
		t.Helper()
		content, err := json.Marshal(map[string]string{"endpoint": endpoint, "privateIP": ip,
			"caSHA256": proposed.CASHA256, "username": "fixture-user", "password": "fixture-password"})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(credentialRoot, id+".json")
		if err := os.WriteFile(file, content, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	oldCredentialPath := writeSlot(old, oldIP)
	verify := "--verify-credentials-dir=" + credentialRoot
	pin := "--expect-source=" + proposed.SourceID
	reject(plan, ip, "--expect="+fresh, verify) // Only the old slot exists.
	reject(apply, ip, pin, "--expect="+fresh, verify)
	reject("--select="+old, "--expect="+fresh, verify)
	wrongCredentialPath := writeSlot(proposed.SourceID, oldIP)
	reject(apply, ip, pin, "--expect="+fresh, verify)
	if err := os.Remove(wrongCredentialPath); err != nil {
		t.Fatal(err)
	}
	newCredentialPath := writeSlot(proposed.SourceID, newIP)
	if err := os.Chmod(newCredentialPath, 0644); err != nil {
		t.Fatal(err)
	}
	reject(apply, ip, pin, "--expect="+fresh, verify)
	if _, unchanged := book(); unchanged != fresh {
		t.Fatal("credential preflight refusal changed the source")
	}
	if err := os.Chmod(newCredentialPath, 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := run(plan, ip, "--expect="+fresh, verify); err != nil ||
		!bytes.Contains(raw, []byte(`"credentialSlotVerified":true`)) || bytes.Contains(raw, []byte("fixture-password")) ||
		bytes.Contains(raw, []byte(credentialRoot)) {
		t.Fatalf("preflight did not confirm only the private slot match: %s %v", raw, err)
	}
	credentials, err := core.OpenNativeDAVCredentialDirectory(credentialRoot, dir)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := before.Source(old)
	if loaded, err := credentials.Load(prior); err != nil || loaded == nil {
		t.Fatal("old credential should be available before acceptance", err)
	}
	reject(apply, "--private-ip=192.168.12.38", pin, "--expect="+fresh)
	reject(apply, ip, pin, "--expect="+digest)
	if raw, err = run(apply, ip, pin, "--expect="+fresh, verify); err != nil ||
		!bytes.Contains(raw, []byte(`"restartRequired":true`)) || !bytes.Contains(raw, []byte(proposed.SourceID)) ||
		!bytes.Contains(raw, []byte(`"credentialSlotVerified":true`)) || bytes.Contains(raw, []byte("fixture-password")) {
		t.Fatalf("apply did not commit the planned destination: %s %v", raw, err)
	}
	after, changed := book()
	if changed == fresh || after.Active != proposed.SourceID || len(after.Sources) != len(before.Sources) {
		t.Fatal("rebind did not preserve membership and default role")
	}
	selection, ok := after.Source(after.Active)
	if !ok || selection.Collection != endpoint || selection.PrivateIP != newIP || !selection.PrivateLAN ||
		!bytes.Equal(selection.CA, der) {
		t.Fatal("rebind changed more than the pinned private IP")
	}
	if _, found := after.Source(old); found {
		t.Fatal("old source ID still selectable")
	}
	for _, row := range before.Sources {
		if row.ID == old {
			continue
		}
		got, found := after.Source(row.ID)
		if !found || got.Collection != row.Selection.Collection || got.PrivateIP != row.Selection.PrivateIP ||
			!bytes.Equal(got.CA, row.Selection.CA) {
			t.Fatal("unrelated source changed")
		}
	}
	if _, cert, privateLAN, ip, err := readRegisteredDAVSelection(dir, "1", ""); err != nil || ip != newIP {
		t.Fatal("next CLI process did not load the accepted network binding", err)
	} else if loaded, err := core.LoadNativeDAVSourceCredentials(oldCredentialPath, dir, endpoint, cert, privateLAN, ip); err == nil || loaded != nil {
		t.Fatal("the old explicit secret was accepted for the new private address")
	}
	if loaded, err := credentials.Load(selection); err != nil || loaded == nil {
		t.Fatal("the new source did not use its explicitly staged credential", err)
	}
	if _, err := os.Stat(oldCredentialPath); err != nil {
		t.Fatal("offline move deleted the old credential", err)
	}
	if _, err := os.Stat(newCredentialPath); err != nil {
		t.Fatal("offline move touched the staged credential", err)
	}
	reject(apply, ip, pin, "--expect="+changed)
	var other string
	for _, row := range before.Sources {
		if row.ID != old {
			other = row.ID
		}
	}
	if _, err := run("--select="+other, "--expect="+changed); err != nil {
		t.Fatal(err)
	}
	_, selectedDigest := book()
	if _, err := run("--rebind-ip="+proposed.SourceID, "--private-ip="+oldIP, "--expect-source="+old, "--expect="+selectedDigest); err != nil {
		t.Fatal("failed to rebind a non-default source to its explicitly reviewed old address", err)
	}
	rolledBack, _ := book()
	if _, found := rolledBack.Source(old); !found || rolledBack.Active != other {
		t.Fatal("updating a non-default source changed the selected source")
	}
}

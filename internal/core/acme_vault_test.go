package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func acmeVaultFixture(t *testing.T) (string, string, ACMEVaultBinding) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	vault := filepath.Join(root, "vault")
	masterDir := filepath.Join(root, "master")
	for _, p := range []string{vault, masterDir} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		t.Fatal(e)
	}
	master := filepath.Join(masterDir, "master.json")
	raw := fmt.Sprintf(`{"version":1,"key":"%s"}`, base64.RawStdEncoding.EncodeToString(key))
	if e := os.WriteFile(master, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	return vault, master, ACMEVaultBinding{Owner: "owned-operator", Epoch: 1}
}
func TestACMEVaultPersistsOnlyCiphertextAndSignsAfterActualReopen(t *testing.T) {
	path, master, binding := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, binding)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := v.Stage(binding, "account")
	if e != nil {
		t.Fatal(e)
	}
	lease, e := v.Lease(binding, ref)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256([]byte("owned ACME JWS input"))
	sig, e := lease.Sign(rand.Reader, hash[:], crypto.SHA256)
	if e != nil || !ecdsa.VerifyASN1(lease.Public().(*ecdsa.PublicKey), hash[:], sig) {
		t.Fatalf("signature %v", e)
	}
	v.Close()
	if _, e = lease.Sign(rand.Reader, hash[:], crypto.SHA256); e == nil {
		t.Fatal("closed lease signed")
	}
	raw, e := os.ReadFile(filepath.Join(path, "vault.json"))
	if e != nil {
		t.Fatal(e)
	}
	if len(raw) == 0 {
		t.Fatal("missing durable envelope")
	}
	v, e = OpenACMEVault(path, master, binding)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	again, e := v.Lease(binding, ref)
	if e != nil {
		t.Fatal(e)
	}
	sig, e = again.Sign(rand.Reader, hash[:], crypto.SHA256)
	if e != nil || !ecdsa.VerifyASN1(again.Public().(*ecdsa.PublicKey), hash[:], sig) {
		t.Fatalf("restart signature %v", e)
	}
}

func TestACMEVaultMasterMustRemainOutsideEvenShortRelativeName(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	raw, _ := os.ReadFile(master)
	inside := filepath.Join(path, "k")
	if e := os.WriteFile(inside, raw, 0600); e != nil {
		t.Fatal(e)
	}
	v, e := CreateACMEVault(path, inside, b)
	if e == nil {
		v.Close()
		t.Fatal("master accepted inside encrypted vault")
	}
}
func TestACMEVaultDirectoryReplacementCannotPublishStage(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	v.fault = func(stage string) error {
		if stage == "object.before-rename" {
			if e := os.Rename(path, path+"-replaced"); e != nil {
				return e
			}
			return os.Mkdir(path, 0700)
		}
		return nil
	}
	if _, e = v.Stage(b, "leaf"); e == nil {
		t.Fatal("stage published after live directory replaced")
	}
}

func TestACMEVaultFaultBoundariesFenceAndReopenWithoutReplay(t *testing.T) {
	for _, prefix := range []string{"pending", "object", "committed"} {
		for _, point := range []string{"created", "before-file-sync", "before-rename", "after-rename", "before-directory-sync", "after-directory-sync"} {
			t.Run(prefix+"."+point, func(t *testing.T) {
				path, master, b := acmeVaultFixture(t)
				v, e := CreateACMEVault(path, master, b)
				if e != nil {
					t.Fatal(e)
				}
				original, e := v.Stage(b, "account")
				if e != nil {
					t.Fatal(e)
				}
				v.fault = func(s string) error {
					if s == prefix+"."+point {
						return fmt.Errorf("owned injected fault")
					}
					return nil
				}
				if ref, e := v.Stage(b, "leaf"); e == nil || ref.ID != "" {
					t.Fatal("uncertain write returned accepted ref")
				}
				if _, e = v.Lease(b, original); e == nil {
					t.Fatal("in-process uncertainty not fenced")
				}
				v.Close()
				before, _ := os.ReadFile(filepath.Join(path, "vault.json"))
				jbefore, _ := os.ReadFile(filepath.Join(path, "vault.journal"))
				again, e := OpenACMEVault(path, master, b)
				if e == nil {
					defer again.Close()
					if _, e = again.Lease(b, original); e != nil {
						t.Fatal("reopened committed snapshot lost original", e)
					}
				}
				after, _ := os.ReadFile(filepath.Join(path, "vault.json"))
				jafter, _ := os.ReadFile(filepath.Join(path, "vault.journal"))
				if !bytes.Equal(before, after) || !bytes.Equal(jbefore, jafter) {
					t.Fatal("open repaired/replayed uncertain transaction")
				}
				shouldOpen := prefix == "pending" && (point == "created" || point == "before-file-sync" || point == "before-rename") || prefix == "committed" && (point == "after-rename" || point == "before-directory-sync" || point == "after-directory-sync")
				if shouldOpen != (e == nil) {
					t.Fatalf("observed durable commit classification wrong: %v", e)
				}
			})
		}
	}
}
func TestACMEVaultOwnerEpochTamperAndDoubleOpen(t *testing.T) {
	for _, mode := range []string{"owner", "epoch", "master", "ciphertext", "journal", "permissions", "double"} {
		t.Run(mode, func(t *testing.T) {
			path, master, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(path, master, b)
			if e != nil {
				t.Fatal(e)
			}
			ref, e := v.Stage(b, "leaf")
			if e != nil {
				t.Fatal(e)
			}
			if mode == "double" {
				defer v.Close()
				if x, e := OpenACMEVault(path, master, b); e == nil {
					x.Close()
					t.Fatal("double custody")
				}
				return
			}
			v.Close()
			switch mode {
			case "owner":
				b.Owner = "foreign"
			case "epoch":
				b.Epoch++
			case "master":
				replacement := make([]byte, 32)
				rand.Read(replacement)
				raw := []byte(fmt.Sprintf(`{"version":1,"key":"%s"}`, base64.RawStdEncoding.EncodeToString(replacement)))
				os.WriteFile(master, raw, 0600)
			case "ciphertext":
				raw, _ := os.ReadFile(filepath.Join(path, "vault.json"))
				var env acmeVaultEnvelope
				if json.Unmarshal(raw, &env) != nil {
					t.Fatal("fixture")
				}
				env.Ciphertext[0] ^= 1
				raw, _ = json.Marshal(env)
				os.WriteFile(filepath.Join(path, "vault.json"), raw, 0600)
			case "journal":
				os.WriteFile(filepath.Join(path, "vault.journal"), []byte(`{}`), 0600)
			case "permissions":
				os.Chmod(filepath.Join(path, "vault.json"), 0644)
			}
			if x, e := OpenACMEVault(path, master, b); e == nil {
				x.Close()
				t.Fatal("unsafe reopen", mode, ref)
			}
		})
	}
}
func TestACMEVaultRevokePersistsAndCloseJoinsActualSignLease(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := v.Stage(b, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	lease, e := v.Lease(b, ref)
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	v.fault = func(s string) error {
		if s == "sign.after" {
			close(entered)
			<-release
		}
		return nil
	}
	h := sha256.Sum256([]byte("owned"))
	done := make(chan error, 1)
	go func() { _, e := lease.Sign(rand.Reader, h[:], crypto.SHA256); done <- e }()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- v.Revoke() }()
	select {
	case <-closed:
		t.Fatal("revoke failed to join signing lease")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if e := <-done; e == nil {
		t.Fatal("revoked signature returned")
	}
	if e := <-closed; e != nil {
		t.Fatal(e)
	}
	if x, e := OpenACMEVault(path, master, b); e == nil {
		x.Close()
		t.Fatal("revocation lost on reopen")
	}
}
func TestACMEVaultPrivateObjectsNotInJSONOrOrdinaryRoot(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	ref, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	lease, e := v.Lease(b, ref)
	if e != nil {
		t.Fatal(e)
	}
	v.mu.Lock()
	payload, e := v.decrypt()
	if e != nil {
		t.Fatal(e)
	}
	secret := append([]byte(nil), payload.Items[0].PKCS8...)
	clearACMEPayload(&payload)
	v.mu.Unlock()
	defer clear(secret)
	raw, _ := os.ReadFile(filepath.Join(path, "vault.json"))
	if bytes.Contains(raw, secret) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(secret))) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("plaintext key persisted")
	}
	for _, obj := range []any{v, lease} {
		public, _ := json.Marshal(obj)
		if !bytes.Contains(public, []byte("[private ACME")) || !strings.Contains(fmt.Sprintf("%+v", obj), "[private ACME") {
			t.Fatal("private object serialized")
		}
	}
}

func TestACMEVaultRealSubprocessReopen(t *testing.T) {
	if os.Getenv("HAPPY_TEST_ACME_VAULT_CHILD") == "1" {
		var ref ACMEVaultRef
		if json.Unmarshal([]byte(os.Getenv("HAPPY_TEST_ACME_VAULT_REF")), &ref) != nil {
			t.Fatal("child ref")
		}
		v, e := OpenACMEVault(os.Getenv("HAPPY_TEST_ACME_VAULT_ROOT"), os.Getenv("HAPPY_TEST_ACME_VAULT_MASTER"), ACMEVaultBinding{"owned-operator", 1})
		if e != nil {
			t.Fatal(e)
		}
		defer v.Close()
		signer, e := v.Lease(ACMEVaultBinding{"owned-operator", 1}, ref)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256([]byte("fresh process signature"))
		sig, e := signer.Sign(rand.Reader, h[:], crypto.SHA256)
		if e != nil || !ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), h[:], sig) {
			t.Fatal("child signature", e)
		}
		return
	}
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	v.Close()
	raw, _ := json.Marshal(ref)
	before, _ := os.ReadFile(filepath.Join(path, "vault.json"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestACMEVaultRealSubprocessReopen$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_ACME_VAULT_CHILD=1", "HAPPY_TEST_ACME_VAULT_ROOT="+path, "HAPPY_TEST_ACME_VAULT_MASTER="+master, "HAPPY_TEST_ACME_VAULT_REF="+string(raw))
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("real subprocess failed %v %s", e, out)
	}
	after, _ := os.ReadFile(filepath.Join(path, "vault.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("read/sign restart rewrote vault")
	}
}

//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type nativeWorkspaceWitness struct {
	root, reader, conf, physical string
	profile                      map[string]any
	private                      []string
}

func newNativeWorkspaceWitness(t *testing.T, base, secrets, defaultFile, defaultPassword string, ordinary bool) *nativeWorkspaceWitness {
	t.Helper()
	privateRoot := filepath.Join(base, "workspace-data")
	d := filepath.Join(base, "stock-client")
	for _, directory := range []string{d, privateRoot} {
		if e := os.Mkdir(directory, 0700); e != nil {
			t.Fatal(e)
		}
	}
	put := func(p string, b []byte) string {
		t.Helper()
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	secretsList := []string{privateRoot, defaultFile}
	auth := func(file, user, password string) string {
		t.Helper()
		put(filepath.Join(d, file+".auth"), []byte(fmt.Sprintf("username = %s\npassword = %s\ndomain = WORKGROUP\n", user, password)))
		p := filepath.Join(secrets, file+".json")
		row, _ := json.Marshal(map[string]string{"username": user, "password": password})
		secretsList = append(secretsList, user, password, p)
		return put(p, row)
	}
	writer := auth("writer", "workspace-writer", "owned-native-workspace-writer-separate-password")
	reader := auth("reader", "workspace-reader", "owned-native-workspace-reader-separate-password")
	put(filepath.Join(d, "default.auth"), []byte("username = smb-reader\npassword = "+defaultPassword+"\ndomain = WORKGROUP\n"))
	conf := put(filepath.Join(d, "client.conf"), []byte("[global]\nworkgroup = WORKGROUP\nclient min protocol = SMB3_11\nclient max protocol = SMB3_11\nclient signing = mandatory\nname resolve order = host\ninterfaces = 127.0.0.1/8\nbind interfaces only = yes\n"))
	put(filepath.Join(d, "source.bin"), []byte("native managed workbench upload bytes \x00\xa5"))
	profile := map[string]any{"name": "project-files", "directory": privateRoot, "writerCredentialFile": writer, "readerCredentialFiles": []string{reader}}
	if ordinary {
		other := auth("second", "separate-writer", "owned-second-writer-signed-fixture-password")
		profile["backend"] = "directory"
		profile["additionalWriterCredentialFiles"] = []string{other}
		// Simulate an owned directory pre-populated with a decomposed disk name.
		put(filepath.Join(privateRoot, "Re\u0301sume\u0301.txt"), []byte("owned canonical listing payload"))
		put(filepath.Join(d, "large.bin"), bytes.Repeat([]byte("ordinary nested file payload\n"), 105000))
	}
	return &nativeWorkspaceWitness{d, reader, conf, privateRoot, profile, secretsList}
}

func (w *nativeWorkspaceWitness) verify(t *testing.T, ctx context.Context, addr string, first, ordinary bool) {
	t.Helper()
	host, port, e := net.SplitHostPort(addr)
	if e != nil || host != "127.0.0.1" {
		t.Fatal("owned loopback fixture required", addr, e)
	}
	check := func(auth, share, operation string, allowed bool) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, os.Getenv("HAPPY_STOCK_SMBCLIENT"), "//127.0.0.1/"+share, "-I", host, "-p", port, "-s", w.conf, "-A", filepath.Join(w.root, auth+".auth"), "--use-kerberos=off", "--client-protection=sign", "-c", operation)
		cmd.Dir = w.root
		cmd.Env = append(os.Environ(), "HOME="+w.root, "LD_LIBRARY_PATH="+os.Getenv("HAPPY_SMBCLIENT_LIBRARY_PATH"))
		out, err := cmd.CombinedOutput()
		if allowed {
			if err != nil || bytes.Contains(out, []byte("NT_STATUS_")) {
				t.Fatalf("expected stock Samba %s on %s (%s): %v %s", auth, share, operation, err, out)
			}
		} else if !strings.Contains(string(out), "NT_STATUS_ACCESS_DENIED") && !strings.Contains(string(out), "NT_STATUS_MEDIA_WRITE_PROTECTED") {
			t.Fatalf("expected stock Samba policy rejection for %s on %s (%s): %v %s", auth, share, operation, err, out)
		}
		return out
	}
	if first {
		check("writer", "project-files", "put source.bin Draft.bin", true)
		check("writer", "project-files", "rename Draft.bin Archive.bin", true)
		if concurrent := w.signedSession(t, ctx, addr); concurrent != nil {
			check("writer", "project-files", "put source.bin Side.bin", true)
			concurrent("concurrent", "existing signed reader saw another client's write")
		}
	} else {
		_ = os.Remove(filepath.Join(w.root, "readback.bin"))
	}
	check("reader", "project-files", "get Archive.bin readback.bin", true)
	check("reader", "project-files", "put source.bin Denied.bin", false)
	check("reader", "project-files", "rename Archive.bin Denied.bin", false)
	check("reader", "project-files", "del Archive.bin", false)
	check("reader", "project-files", "get Archive.bin readback.bin", true)
	got, e := os.ReadFile(filepath.Join(w.root, "readback.bin"))
	want, e2 := os.ReadFile(filepath.Join(w.root, "source.bin"))
	if e != nil || e2 != nil || !bytes.Equal(got, want) {
		t.Fatal("collaborator read did not return exact committed bytes", e, e2)
	}
	if ordinary {
		if first {
			check("writer", "project-files", "mkdir Team", true)
			check("writer", "project-files", "cd Team; put large.bin Draft.bin; rename Draft.bin Final.bin", true)
			check("second", "project-files", "cd Team; put source.bin Other.bin", true)
			check("second", "project-files", "cd Team; mkdir Review", true)
			check("writer", "project-files", "mkdir Incoming; mkdir SignedArchive; cd Incoming; mkdir Nested; cd Nested; put source.bin Note.bin", true)
			check("reader", "project-files", `rename Incoming SignedArchive\Incoming`, false)
			check("second", "project-files", `rename Incoming SignedArchive\Incoming`, true)
		}
		listed := check("reader", "project-files", "ls", true)
		if !bytes.Contains(listed, []byte("Résumé.txt")) || bytes.Contains(listed, []byte("Re\u0301sume\u0301.txt")) {
			t.Fatal("signed listing did not show exact canonical spelling:", string(listed))
		}
		_ = os.Remove(filepath.Join(w.root, "canonical-read.bin"))
		check("reader", "project-files", "get Résumé.txt canonical-read.bin", true)
		canonical, ce := os.ReadFile(filepath.Join(w.root, "canonical-read.bin"))
		original, oe := os.ReadFile(filepath.Join(w.physical, "Re\u0301sume\u0301.txt"))
		if ce != nil || oe != nil || string(canonical) != "owned canonical listing payload" || !bytes.Equal(canonical, original) {
			t.Fatal("canonical name did not read unchanged original on disk", ce, oe)
		}
		_ = os.Remove(filepath.Join(w.root, "moved-verified.bin"))
		check("reader", "project-files", `cd SignedArchive; cd Incoming; cd Nested; get Note.bin moved-verified.bin`, true)
		moved, me := os.ReadFile(filepath.Join(w.root, "moved-verified.bin"))
		movedOnDisk, de := os.ReadFile(filepath.Join(w.physical, "SignedArchive", "Incoming", "Nested", "Note.bin"))
		_, oldError := os.Stat(filepath.Join(w.physical, "Incoming"))
		if me != nil || de != nil || !bytes.Equal(moved, want) || !bytes.Equal(movedOnDisk, want) || !os.IsNotExist(oldError) {
			t.Fatal("signed folder move did not preserve exact nested bytes and remove old path", me, de, oldError)
		}
		_ = os.Remove(filepath.Join(w.root, "nested-verified.bin"))
		check("reader", "project-files", "cd Team; get Final.bin nested-verified.bin; ls", true)
		check("reader", "project-files", "cd Team; del Other.bin", false)
		actual, be := os.ReadFile(filepath.Join(w.root, "nested-verified.bin"))
		source, we := os.ReadFile(filepath.Join(w.root, "large.bin"))
		physical, pe := os.ReadFile(filepath.Join(w.physical, "Team", "Final.bin"))
		if be != nil || we != nil || pe != nil || len(source) < 2<<20 || !bytes.Equal(actual, source) || !bytes.Equal(physical, source) {
			t.Fatal("nested download and ordinary on-disk bytes were not identical", be, we, pe)
		}
		ordinarySecond, oe := os.ReadFile(filepath.Join(w.physical, "Team", "Other.bin"))
		if oe != nil || !bytes.Equal(ordinarySecond, want) {
			t.Fatal("second distinct writer did not persist exact original bytes", oe)
		}
		if !first {
			check("second", "project-files", "cd Team; del Other.bin; rmdir Review", true)
			if _, e := os.Stat(filepath.Join(w.physical, "Team", "Other.bin")); !os.IsNotExist(e) {
				t.Fatal("authorized removal did not persist", e)
			}
		}
		t.Log("ordinary nested directory, large file, second writer, read-only reviewer and actual disk bytes verified")
	}
	check("writer", "happy", "ls", false)
	check("reader", "happy", "ls", false)
	check("default", "project-files", "ls", false)
	check("default", "happy", "ls", true)
	check("default", "happy", "put source.bin Denied.bin", false)
	t.Logf("stock Samba signing, writer and reader roles, exact bytes and unchanged default snapshot verified (first startup: %t)", first)
}

// signedSession holds a separate authenticated SMB client active. It is optional
// for package-only tests; the accepted native witness provisions both clients.
func (w *nativeWorkspaceWitness) signedSession(t *testing.T, ctx context.Context, addr string) func(string, string) {
	t.Helper()
	witness := os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT")
	if witness == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, witness, addr, w.reader, "managed-workspace-session")
	output, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	input, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	var failure bytes.Buffer
	cmd.Stderr = &failure
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	stream := bufio.NewScanner(output)
	if !stream.Scan() || stream.Text() != "signed session ready" {
		t.Fatal("independent authenticated workspace reader did not mount")
	}
	return func(action, expect string) {
		t.Helper()
		if _, e = io.WriteString(input, action+"\n"); e != nil {
			t.Fatal(e)
		}
		_ = input.Close()
		passed := stream.Scan() && stream.Text() == expect
		e = cmd.Wait()
		waited = true
		if !passed || e != nil {
			t.Fatalf("existing signed session: %v %q", e, failure.String())
		}
	}
}

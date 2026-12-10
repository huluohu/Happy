//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeManagedSMBStatusAndListenerLifecycle(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{})
}

func TestNativeManagedSMBAdditionalSignedShares(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{additional: true})
}

func TestNativeManagedSMBDisjointShareAccounts(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{additional: true, separate: true})
}

func TestNativeManagedSMBMultipleTeamReaders(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{additional: true, separate: true, readers: true})
}

func TestNativeManagedSMBDefaultShareReaders(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{additional: true, defaultReader: true, liveRevoke: true})
}

func TestNativeManagedSMBCredentialInvalidationKeepsManagementAvailable(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{liveRevoke: true})
}

func TestNativeManagedSMBChineseDirectory(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{chinese: true})
}

func TestNativeManagedSMBChineseDirectoryWithFinderMetadata(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{chinese: true, finderMetadata: true})
}

func TestNativeManagedSMBLatinAccentDirectory(t *testing.T) {
	testNativeManagedSMBShares(t, smbNativeFixture{accents: true, finderMetadata: true})
}

func TestNativeManagedSMBPersistentWorkspaceRoles(t *testing.T) {
	if os.Getenv("HAPPY_STOCK_SMBCLIENT") == "" {
		t.Skip("stock Samba client is required")
	}
	testNativeManagedSMBShares(t, smbNativeFixture{workspace: true})
}

func TestNativeManagedSMBOrdinaryDirectoryRoles(t *testing.T) {
	if os.Getenv("HAPPY_STOCK_SMBCLIENT") == "" {
		t.Skip("stock Samba client is required")
	}
	testNativeManagedSMBShares(t, smbNativeFixture{workspace: true, ordinary: true})
}

type smbNativeFixture struct {
	workspace, ordinary, stockDualRevoke                                                       bool
	additional, separate, chinese, finderMetadata, accents, readers, liveRevoke, defaultReader bool
}

func testNativeManagedSMBShares(t *testing.T, fixture smbNativeFixture) {
	additional, separate, chinese := fixture.additional, fixture.separate, fixture.chinese
	base := t.TempDir()
	data, source, secrets := filepath.Join(base, "happy-data"), filepath.Join(base, "shared"), filepath.Join(base, "secrets")
	dirName, nestedName, witnessMode := "nested", "second.bin", "directory"
	if chinese {
		dirName, nestedName, witnessMode = "团队 文件", "季度 报告.bin", "chinese-directory"
	}
	if fixture.accents {
		dirName, nestedName, witnessMode = "E\u0301quipe privée", "Re\u0301sume\u0301.bin", "accent-directory"
	}
	for _, dir := range []string{data, source, secrets, filepath.Join(source, dirName)} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const fixturePassword = "smb-fixture-secret-randomized-id-12345"
	const adminPassword = "synthetic native SMB management passphrase"
	smbFile, credentialFile := filepath.Join(source, "witness.bin"), filepath.Join(secrets, "credential.json")
	for p, body := range map[string][]byte{
		smbFile: []byte("native read-only payload\x00\xff"),
		filepath.Join(source, dirName, nestedName): {9, 0xff, 0, 0x80},
		credentialFile: []byte(fmt.Sprintf(`{"username":"smb-reader","password":%q}`, fixturePassword)),
	} {
		if err := os.WriteFile(p, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if fixture.finderMetadata {
		if err := os.WriteFile(filepath.Join(source, dirName, ".DS_Store"), []byte("owned synthetic metadata"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	profile := filepath.Join(secrets, "profile.json")
	oa, ob := rawFreeTCP4Address(t), rawFreeTCP4Address(t)
	if oa == ob {
		ob = rawFreeTCP4Address(t)
	}
	_, managementPort, _ := net.SplitHostPort(oa)
	_, smbPort, _ := net.SplitHostPort(ob)
	number, _ := strconv.Atoi(smbPort)
	hostProfile := map[string]any{"version": 1, "directory": source, "credentialFile": credentialFile, "port": number}
	teamSource := filepath.Join(base, "team-private-source")
	teamFile := filepath.Join(teamSource, "witness.bin")
	teamCredential := credentialFile
	const teamPassword = "owner-team-archive-credential-do-not-log-62"
	const reviewerPassword = "synthetic-private-review-reader-password-9"
	reviewerCredential := filepath.Join(secrets, "reviewer.json")
	defaultReaderFile := filepath.Join(secrets, "default-collaborator.json")
	const defaultReaderPassword = "native-default-smb-collaborator-2026"
	if fixture.defaultReader {
		raw := []byte(fmt.Sprintf(`{"username":"main-collaborator","password":%q}`, defaultReaderPassword))
		if err := os.WriteFile(defaultReaderFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		hostProfile["readerCredentialFiles"] = []string{defaultReaderFile}
	}

	if additional {
		if e := os.Mkdir(teamSource, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(teamFile, []byte("second private share payload\x00\xfe"), 0600); e != nil {
			t.Fatal(e)
		}
		team := map[string]any{"name": "team-files", "directory": teamSource}
		if separate {
			teamCredential = filepath.Join(secrets, "team-credential.json")
			if e := os.WriteFile(teamCredential, []byte(fmt.Sprintf(`{"username":"team-reader","password":%q}`, teamPassword)), 0600); e != nil {
				t.Fatal(e)
			}
			team["credentialFile"] = teamCredential
		}
		if fixture.readers {
			if e := os.WriteFile(reviewerCredential, []byte(fmt.Sprintf(`{"username":"team-reviewer","password":%q}`, reviewerPassword)), 0600); e != nil {
				t.Fatal(e)
			}
			team["readerCredentialFiles"] = []string{reviewerCredential}
		}
		hostProfile["additionalShares"] = []map[string]any{team}
	}
	var teamWorkspace *nativeWorkspaceWitness
	if fixture.workspace {
		teamWorkspace = newNativeWorkspaceWitness(t, base, secrets, credentialFile, fixturePassword, fixture.ordinary)
		hostProfile["persistentWorkspace"] = teamWorkspace.profile
	}
	raw, _ := json.Marshal(hostProfile)
	if e := os.WriteFile(profile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ownedCA := reloadCA(t, 1)
	tlsMaterial, _ := ownedCA.material(t, 2, time.Now().Add(time.Hour))
	tlsJSON := filepath.Join(data, "admin-tls.json")
	if e := os.WriteFile(tlsJSON, tlsMaterial, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned SMB fixture","license":"CC0","entries":["fixture rejected phrase"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	draft, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "smb-owner", DisplayName: "Owner"}, adminPassword)
	if e == nil {
		_, e = local.Execute(draft.ID, true)
	}
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	const route = "/api/smb-local/status"
	origin := "https://localhost:" + managementPort
	assertNoSMB := func() {
		t.Helper()
		c, e := net.DialTimeout("tcp4", ob, 250*time.Millisecond)
		if e == nil {
			c.Close()
			t.Fatal("SMB listener unexpectedly stayed open")
		}
	}
	cases := []bool{false, true}
	if fixture.workspace || fixture.stockDualRevoke {
		cases = append(cases, true)
	}
	for phase, active := range cases {
		t.Run(fmt.Sprintf("enabled-%t-phase-%d", active, phase), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			recovered := fixture.stockDualRevoke && phase == 2
			if recovered {
				assertNoSMB()
				// Change only the reviewed synthetic profile and leave the removed collaborator absent.
				delete(hostProfile, "readerCredentialFiles")
				updated, err := json.Marshal(hostProfile)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(profile, updated, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(defaultReaderFile); err != nil {
					t.Fatal(err)
				}
				var checked bytes.Buffer
				if err := runSMBProfileCheck(ctx, []string{"--profile=" + profile, "--data=" + data, "--management-listen=" + oa}, &checked); err != nil ||
					checked.String() != "smb_profile_snapshot_verified shares=2 accounts=2 listeners_not_checked\n" {
					t.Fatalf("revised synthetic profile could not be reviewed offline: %v %q", err, checked.String())
				}
				assertNoSMB()
			}
			args := []string{"--data=" + data, "--listen=" + oa, "--management-origin=" + origin, "--management-tls-input=" + tlsJSON}
			if active {
				args = append(args, "--smb-native-profile="+profile)
			}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, args...)
			}
			log, e := os.Create(filepath.Join(t.TempDir(), "main.log"))
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			stopped := false
			stop := func() {
				if stopped {
					return
				}
				stopped = true
				_ = cmd.Process.Signal(os.Interrupt)
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					cancel()
					<-done
				}
				if t.Failed() {
					b, _ := os.ReadFile(log.Name())
					t.Log(string(b))
				}
			}
			defer stop()
			roots := x509.NewCertPool()
			roots.AddCert(ownedCA.cert)
			jar, _ := cookiejar.New(nil)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, DialContext: func(c context.Context, _ string, address string) (net.Conn, error) {
				if address != "localhost:"+managementPort {
					return nil, fmt.Errorf("unexpected managed authority")
				}
				return (&net.Dialer{}).DialContext(c, "tcp4", oa)
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Jar: jar, Timeout: 4 * time.Second}
			start := time.Now()
			for {
				res, e := client.Get(origin + "/api/auth/mode")
				if e == nil {
					res.Body.Close()
					if res.StatusCode == 200 {
						break
					}
				}
				if time.Since(start) > 4*time.Second {
					t.Fatalf("native management did not start: %v", e)
				}
				time.Sleep(30 * time.Millisecond)
			}
			var signed struct {
				SessionStamp string
				OwnerStamp   string
			}
			call := func(method, path string, body []byte, status int) []byte {
				t.Helper()
				r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Origin", origin)
				if body != nil {
					r.Header.Set("Content-Type", "application/json")
				}
				if signed.SessionStamp != "" {
					r.Header.Set("X-Happy-Session", signed.SessionStamp)
					r.Header.Set("X-Happy-Owner", signed.OwnerStamp)
				}
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				raw, e := io.ReadAll(io.LimitReader(res.Body, 16384))
				if e != nil || res.StatusCode != status || bytes.Contains(raw, []byte(fixturePassword)) || bytes.Contains(raw, []byte(credentialFile)) || bytes.Contains(raw, []byte(source)) {
					t.Fatalf("%s status=%d expected=%d body=%q err=%v", path, res.StatusCode, status, raw, e)
				}
				return raw
			}
			call("GET", route, nil, 403)
			login, _ := json.Marshal(map[string]string{"username": "smb-owner", "password": adminPassword})
			call("POST", "/api/login", login, 200)
			if json.Unmarshal(call("GET", "/api/state", nil, 200), &signed) != nil || signed.SessionStamp == "" || signed.OwnerStamp == "" {
				t.Fatal("no management scope")
			}
			var status core.NativeSMBStatus
			statusBody := call("GET", route, nil, 200)
			if json.Unmarshal(statusBody, &status) != nil || status.Enabled != active || status.Listening != active {
				t.Fatal("SMB status did not match installed choice", status)
			}
			var statusFields map[string]any
			if err := json.Unmarshal(statusBody, &statusFields); err != nil {
				t.Fatal(err)
			}
			if _, marked := statusFields["revocationAffectedAccounts"]; marked {
				t.Fatal("normal startup incorrectly reports a credential revocation")
			}
			if active {
				if fixture.readers && (bytes.Contains(statusBody, []byte(reviewerCredential)) || bytes.Contains(statusBody, []byte("team-reviewer"))) {
					t.Fatal("owner status disclosed a credential identity or path")
				}
				if fixture.defaultReader && (bytes.Contains(statusBody, []byte("main-collaborator")) || bytes.Contains(statusBody, []byte(defaultReaderFile))) {
					t.Fatal("owner status disclosed default collaborator credentials")
				}
				if additional && (!bytes.Contains(statusBody, []byte(`"additionalShares":["team-files"]`)) || bytes.Contains(statusBody, []byte(teamSource))) {
					t.Fatal("owner output must include only the additional share label")
				}
				if status.Address != ob || status.Share != "happy" || !status.ReadOnly || !status.SigningRequired {
					t.Fatal("managed status lost signing or authority", status)
				}
				if recovered {
					readRecoveredStockSMBPeer(t, ctx, ob, "happy", "smb-reader", fixturePassword, smbFile)
					readRecoveredStockSMBPeer(t, ctx, ob, "team-files", "team-reader", teamPassword, teamFile)
					assertRevokedStockSMBPeer(t, ctx, ob, "happy", "main-collaborator", defaultReaderPassword, smbFile)
					if _, err := os.Stat(defaultReaderFile); !os.IsNotExist(err) {
						t.Fatal("reviewed restart recreated the removed collaborator credential")
					}
				} else if witness := os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT"); witness != "" {
					firstArgs := []string{ob, credentialFile, smbFile, witnessMode}
					if separate {
						firstArgs = append(firstArgs, "happy", "team-files")
					}
					log, e := exec.CommandContext(ctx, witness, firstArgs...).CombinedOutput()
					if e != nil || !bytes.Contains(log, []byte("signed request and response")) {
						t.Fatalf("independent signed witness failed %v %s", e, log)
					}
					if chinese && !bytes.Contains(log, []byte("Chinese SMB directory listed and read")) {
						t.Fatalf("missing independent Chinese SMB assertion: %s", log)
					}
					if fixture.accents && !bytes.Contains(log, []byte("Canonical and decomposed Latin SMB reads verified")) {
						t.Fatalf("missing independent SMB accent assertion: %s", log)
					}
					t.Log(string(log))
					if fixture.defaultReader {
						got, err := exec.CommandContext(ctx, witness, ob, defaultReaderFile, smbFile, "directory", "happy", "team-files").CombinedOutput()
						if err != nil || !bytes.Contains(got, []byte("signed request and response")) ||
							!bytes.Contains(got, []byte("Known sibling share refused authenticated account")) {
							t.Fatalf("independent collaborator witness failed: %v %s", err, got)
						}
						t.Log("main collaborator verified, other share refused:", string(got))
					}
					if additional {
						secondArgs := []string{ob, teamCredential, teamFile, "file", "team-files"}
						if separate {
							secondArgs = append(secondArgs, "happy")
						}
						second, e := exec.CommandContext(ctx, witness, secondArgs...).CombinedOutput()
						if e != nil || !bytes.Contains(second, []byte("signed request and response")) {
							t.Fatalf("additional signed witness failed: %v %s", e, second)
						}
						t.Log(string(second))
						if fixture.readers {
							reviewer, e := exec.CommandContext(ctx, witness, ob, reviewerCredential, teamFile, "file", "team-files", "happy").CombinedOutput()
							if e != nil || !bytes.Contains(reviewer, []byte("signed request and response")) {
								t.Fatalf("second authorized team reader failed: %v %s", e, reviewer)
							}
							t.Log(string(reviewer))
						}
					}
				} else {
					socket, e := net.DialTimeout("tcp4", ob, time.Second)
					if e != nil {
						t.Fatal(e)
					}
					socket.Close()
				}
				if teamWorkspace != nil {
					if status.WritableWorkspace != "project-files" {
						t.Fatal("missing persistent share status", status)
					}
					for _, private := range teamWorkspace.private {
						if bytes.Contains(statusBody, []byte(private)) {
							t.Fatal("UI status leaked private workspace configuration")
						}
					}
					teamWorkspace.verify(t, ctx, ob, phase == 1, fixture.ordinary)
				}
				if !recovered && (fixture.liveRevoke || (teamWorkspace != nil && phase == 2)) {
					var existing func(string, string)
					var stockPeers []stockSMBRevocationPeer
					if fixture.stockDualRevoke {
						stockPeers = append(stockPeers,
							startStockSMBRevocationPeer(t, ctx, ob, "happy", "main-collaborator", defaultReaderPassword, smbFile),
							startStockSMBRevocationPeer(t, ctx, ob, "team-files", "team-reader", teamPassword, teamFile))
					}
					if teamWorkspace != nil {
						existing = teamWorkspace.signedSession(t, ctx, ob)
					}
					conn, err := net.DialTimeout("tcp4", ob, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					// Removing any admitted credential closes all managed SMB,
					// even though the same enrolled HTTPS process remains available.
					revokedFile := credentialFile
					if fixture.defaultReader {
						revokedFile = defaultReaderFile
					}
					if teamWorkspace != nil {
						revokedFile = teamWorkspace.reader
					}
					if fixture.stockDualRevoke {
						unchanged, err := os.ReadFile(revokedFile)
						if err != nil {
							t.Fatal(err)
						}
						replacement := revokedFile + ".replacement"
						if err := os.WriteFile(replacement, unchanged, 0600); err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(replacement, revokedFile); err != nil {
							t.Fatal(err)
						}
						// Allow multiple credential polls before reading with
						// the same two running Samba client processes.
						time.Sleep(3 * smbCredentialWatchInterval)
						for _, peer := range stockPeers {
							peer.readAgain()
						}
						t.Log("same valid credential atomically replaced; both existing signed sessions kept exact reads")
					}
					hidden := revokedFile + ".disabled"
					if err = os.Rename(revokedFile, hidden); err != nil {
						t.Fatal(err)
					}
					defer os.Rename(hidden, revokedFile)
					deadline := time.Now().Add(3 * time.Second)
					for {
						if err = json.Unmarshal(call("GET", route, nil, 200), &status); err != nil {
							t.Fatal(err)
						}
						if status.Enabled && !status.Listening {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("SMB did not close after a private credential was removed")
						}
						time.Sleep(30 * time.Millisecond)
					}
					conn.SetReadDeadline(time.Now().Add(time.Second))
					var octet [1]byte
					if n, err := conn.Read(octet[:]); n != 0 || err != io.EOF {
						t.Fatalf("existing SMB connection stayed open: %d %v", n, err)
					}
					assertNoSMB()
					for _, peer := range stockPeers {
						peer.checkClosed()
					}
					if existing != nil {
						existing("revoke", "existing signed session closed")
					}
					call("GET", "/api/state", nil, 200)
					if err = os.Rename(hidden, revokedFile); err != nil {
						t.Fatal(err)
					}
					time.Sleep(650 * time.Millisecond)
					assertNoSMB()
					if fixture.stockDualRevoke {
						for deadline := time.Now().Add(time.Second); ; time.Sleep(30 * time.Millisecond) {
							body := call("GET", route, nil, 200)
							var after map[string]any
							if e := json.Unmarshal(body, &after); e != nil ||
								bytes.Contains(body, []byte("main-collaborator")) ||
								bytes.Contains(body, []byte(defaultReaderFile)) ||
								bytes.Contains(body, []byte(defaultReaderPassword)) {
								t.Fatal("revoked listener status was invalid or exposed private credential details")
							}
							if after["listening"] == false && after["revocationAffectedAccounts"] == float64(3) {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("owner cannot distinguish credential revocation from a generic stop or see its configured-account impact")
							}
						}
						anonymous := *client
						anonymous.Jar = nil
						request, e := http.NewRequestWithContext(ctx, "GET", origin+route, nil)
						if e != nil {
							t.Fatal(e)
						}
						request.Header.Set("Origin", origin)
						response, e := anonymous.Do(request)
						if e != nil {
							t.Fatal(e)
						}
						body, e := io.ReadAll(io.LimitReader(response.Body, 16384))
						response.Body.Close()
						if e != nil || response.StatusCode != 403 || bytes.Contains(body, []byte("revocationAffectedAccounts")) {
							t.Fatal("unauthenticated request exposed revocation status")
						}
						t.Log("only the enrolled owner could see three configured accounts affected; HTTPS remained available")
					}
					t.Log("revoked SMB listener and connected client while enrolled HTTPS management stayed live")
				}
			} else {
				assertNoSMB()
			}
			stop()
			assertNoSMB()
			captured, err := os.ReadFile(log.Name())
			if teamWorkspace != nil {
				for _, private := range teamWorkspace.private {
					if bytes.Contains(captured, []byte(private)) {
						t.Fatal("native log leaked private workspace configuration")
					}
				}
			}
			if err != nil || bytes.Contains(captured, []byte(fixturePassword)) || bytes.Contains(captured, []byte(credentialFile)) ||
				bytes.Contains(captured, []byte(source)) || bytes.Contains(captured, []byte(profile)) ||
				bytes.Contains(captured, []byte(teamPassword)) || separate && bytes.Contains(captured, []byte(teamCredential)) ||
				fixture.readers && (bytes.Contains(captured, []byte(reviewerPassword)) || bytes.Contains(captured, []byte(reviewerCredential))) ||
				fixture.defaultReader && (bytes.Contains(captured, []byte(defaultReaderPassword)) || bytes.Contains(captured, []byte(defaultReaderFile))) {
				t.Fatal("native log exposed SMB options", err)
			}
		})
	}
	t.Run("port-conflict-is-a-startup-failure", func(t *testing.T) {
		occupied, err := net.Listen("tcp4", ob)
		if err != nil {
			t.Fatal(err)
		}
		defer occupied.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		args := []string{"--data=" + data, "--listen=" + oa, "--management-origin=" + origin, "--management-tls-input=" + tlsJSON, "--smb-native-profile=" + profile}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
			cmd = exec.CommandContext(ctx, bin, args...)
		}
		log, err := cmd.CombinedOutput()
		if ctx.Err() != nil || err == nil || !bytes.Contains(log, []byte("smb_local_listen_failed")) || bytes.Contains(log, []byte(fixturePassword)) {
			t.Fatal("bind conflict was not a safe startup failure", err, string(log))
		}
	})
	if additional {
		rejectStart := func(t *testing.T) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			args := []string{"--data=" + data, "--listen=" + oa, "--management-origin=" + origin,
				"--management-tls-input=" + tlsJSON, "--smb-native-profile=" + profile}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, args...)
			}
			log, e := cmd.CombinedOutput()
			if ctx.Err() != nil || e == nil || !bytes.Contains(log, []byte("smb_local_share_unavailable")) ||
				bytes.Contains(log, []byte(teamSource)) || bytes.Contains(log, []byte(fixturePassword)) ||
				bytes.Contains(log, []byte(teamPassword)) {
				t.Fatal("unsafe secondary input did not stop managed service cleanly", e, string(log))
			}
			assertNoSMB()
		}
		t.Run("invalid-additional-source-never-opens-the-primary-share", func(t *testing.T) {
			if e := os.Chmod(teamFile, 0644); e != nil {
				t.Fatal(e)
			}
			defer os.Chmod(teamFile, 0600)
			rejectStart(t)
		})
		if fixture.readers {
			t.Run("invalid-extra-reader-never-starts-listener", func(t *testing.T) {
				prior, err := os.ReadFile(reviewerCredential)
				if err != nil {
					t.Fatal(err)
				}
				defer os.WriteFile(reviewerCredential, prior, 0600)
				if err := os.WriteFile(reviewerCredential, []byte(fmt.Sprintf(`{"username":"team-reader","password":%q}`, reviewerPassword)), 0600); err != nil {
					t.Fatal(err)
				}
				rejectStart(t)
			})
		}
		if separate {
			t.Run("duplicate-user-with-different-credential-does-not-open-listener", func(t *testing.T) {
				if e := os.WriteFile(teamCredential, []byte(fmt.Sprintf(`{"username":"smb-reader","password":%q}`, teamPassword)), 0600); e != nil {
					t.Fatal(e)
				}
				rejectStart(t)
			})
		}
	}

}

func rawFreeTCP4Address(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	return address
}

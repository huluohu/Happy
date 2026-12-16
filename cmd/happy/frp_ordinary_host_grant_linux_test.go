//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/server"
)

func TestOrdinaryHostApprovalRequiresBothExactRecords(t *testing.T) {
	data, install := t.TempDir(), t.TempDir()
	data = filepath.Clean(data)
	if err := os.Chmod(data, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, err := os.OpenRoot(install)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	info, err := d.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := ordinaryHostIdentity(info)
	if !ok {
		t.Fatal("owned directory has no filesystem identity")
	}
	sum := sha256.Sum256([]byte("approved profile"))
	pin := hex.EncodeToString(sum[:])
	grant := ordinaryHostGrant{Version: 1, Data: data, Directory: identity, ManagementPort: 16666,
		Profile: filepath.Join(data, "approved.json"), ProfileSHA: pin, BinarySHA: pin}
	uid := uint32(os.Geteuid())
	load := func() (*ordinaryHostGrant, error) {
		return readOrdinaryHostGrant(d, a, data, uid)
	}
	if got, err := load(); got != nil || err != nil {
		t.Fatal("unconfigured installation changed", err)
	}
	raw, _ := json.Marshal(grant)
	if err := os.WriteFile(filepath.Join(data, ordinaryHostGrantRecord), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); got != nil || err == nil {
		t.Fatal("app-private file alone became host authority")
	}
	name := ordinaryHostGrantKey(data)
	attest := sha256.Sum256(raw)
	if err := os.WriteFile(filepath.Join(install, name), []byte(hex.EncodeToString(attest[:])+"\n"), 0444); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); got == nil || *got != grant || err != nil {
		t.Fatal("exact independently admitted record not consumed", err)
	}
	if got, err := readOrdinaryHostGrant(d, a, data, uid+1); got != nil || err == nil {
		t.Fatal("untrusted instalment owner accepted")
	}
	// Even if the requested profile itself looks valid, rewriting the app
	// descriptor cannot approve it or silently fall back to an old selection.
	grant.Profile = filepath.Join(data, "replaced.json")
	changed, _ := json.Marshal(grant)
	if err := os.WriteFile(filepath.Join(data, ordinaryHostGrantRecord), changed, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); got != nil || err == nil {
		t.Fatal("changed app grant admitted")
	}
	if err := os.Remove(filepath.Join(data, ordinaryHostGrantRecord)); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); got != nil || err == nil {
		t.Fatal("orphan host approval treated as unconfigured")
	}
	if err := os.Symlink(filepath.Join(install, name), filepath.Join(data, ordinaryHostGrantRecord)); err != nil {
		t.Fatal(err)
	}
	if got, err := load(); got != nil || err == nil {
		t.Fatal("symlink grant accepted")
	}
}

func TestOrdinaryHostApprovalStaysStoppedAndCannotChangePairing(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "service-profile.json")
	profile := ordinaryTCPProfile{Version: 2, Namespace: "owned", ControlPort: 16440,
		Services: []ordinaryTCPService{
			{ID: "alpha", RelayPort: 16441, TargetPort: 16451, Credentials: filepath.Join(root, "alpha")},
			{ID: "beta", RelayPort: 16442, TargetPort: 16452, Credentials: filepath.Join(root, "beta")},
		}}
	raw, _ := json.Marshal(profile)
	sum := sha256.Sum256(raw)
	g := &ordinaryHostGrant{Profile: path, ProfileSHA: hex.EncodeToString(sum[:])}
	got, err := g.parseProfile(raw, []int{16666})
	if err != nil || len(got.Services) != 2 {
		t.Fatal("approved loopback pairing refused", err)
	}
	if _, err = g.parseProfile(raw, []int{16442}); err == nil {
		t.Fatal("approved record bypassed reserved port validation")
	}
	profile.Services[0].TargetPort = 16453
	changed, _ := json.Marshal(profile)
	if _, err = g.parseProfile(changed, nil); err == nil {
		t.Fatal("unapproved A pairing replacement accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan string, 2)
	ended := make(chan string, 2)
	m, err := newOrdinaryTCPManager(ctx, &got, func(ctx context.Context, service ordinaryTCPService, w io.Writer) error {
		_, _ = io.WriteString(w, "owned synthetic worker")
		started <- service.ID
		<-ctx.Done()
		ended <- service.ID
		return errFRPPeerManagedCanceled
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	status := m.Views()
	if len(started) != 0 || len(status) != 2 || status[0].State != "stopped" || status[1].State != "stopped" {
		t.Fatal("admission started a child", status)
	}
	change := func(row server.OrdinaryTCPView, action string) server.OrdinaryTCPView {
		t.Helper()
		req := server.OrdinaryTCPCommand{ID: row.ID, Revision: row.Revision, Action: action, Actor: "owner", Session: "owned session"}
		plan, err := m.Review(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		req.Confirm, req.Plan = true, plan.Plan
		result, err := m.Change(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, row := range status {
		if change(row, "start").State != "starting" {
			t.Fatal("explicit start did not select the owned worker")
		}
		select {
		case id := <-started:
			if id != row.ID {
				t.Fatal("started an unrelated child", id)
			}
		case <-ctx.Done():
			t.Fatal("owned worker did not start")
		}
	}
	current := m.Views()
	if receipt := change(current[0], "stop"); receipt.State != "stopped" || receipt.StoppedFromRevision != current[0].Revision {
		t.Fatal("A stop did not bind its original generation", receipt)
	}
	if id := <-ended; id != "alpha" || m.Views()[1] != current[1] {
		t.Fatal("stopping A changed B", id)
	}
}

func TestPublishOrdinaryHostRecordDoesNotReplaceApproval(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := "approval"
	uid, gid := os.Geteuid(), os.Getegid()
	if err := publishOrdinaryHostRecord(root, name, uid, gid, 0600, []byte("approved")); err != nil {
		t.Fatal(err)
	}
	if err := publishOrdinaryHostRecord(root, name, uid, gid, 0600, []byte("different")); err == nil {
		t.Fatal("second approval replaced original")
	}
	body, err := readOrdinaryHostFile(root, name, uint32(uid), 0600, ordinaryHostGrantMax)
	if err != nil || string(body) != "approved" {
		t.Fatal("original approval changed", err)
	}
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 1 || names[0].Name() != name {
		t.Fatal("approving left temporary records", err)
	}
}

func TestOrdinaryHostApprovalCLIRejectsUnprivileged(t *testing.T) {
	const childData = "HAPPY_TEST_ORDINARY_APPROVE_CHILD"
	if data := os.Getenv(childData); data != "" {
		if os.Getuid() == 0 || os.Geteuid() == 0 {
			t.Fatal("refusing to run a privileged test child")
		}
		sum := sha256.Sum256([]byte("owned fixture, no credentials"))
		digest := hex.EncodeToString(sum[:])
		os.Args = []string{"happy", "frp-ordinary-approve", "--data", data,
			"--profile", filepath.Join(data, "unread-profile.json"),
			"--profile-sha256", digest, "--client-sha256", digest,
			"--management-port", "16666"}
		main()
		os.Exit(0)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("test requires an ordinary non-root process")
	}
	data := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOrdinaryHostApprovalCLIRejectsUnprivileged$")
	cmd.Env = append(os.Environ(), childData+"="+data)
	output, err := cmd.CombinedOutput()
	var failed *exec.ExitError
	if !errors.As(err, &failed) || failed.ExitCode() != 1 ||
		!strings.Contains(string(output), "frp_ordinary_host_grant_unavailable") ||
		strings.Contains(string(output), data) {
		t.Fatal("CLI did not reject an ordinary owner generically", err, string(output))
	}
	files, err := os.ReadDir(data)
	if err != nil || len(files) != 0 {
		t.Fatal("unprivileged command wrote to owned fixture", err)
	}
}

//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDSMRelocationNativePins(t *testing.T) {
	p := Principal{Actor: strings.Repeat("1", 64), IdentityEpoch: strings.Repeat("2", 64)}
	pin := sha256.Sum256([]byte("approved"))
	plan := DSMNativeReviewPlan{Owner: p.Actor, Epoch: p.IdentityEpoch, Store: "fs-" + strings.Repeat("3", 32),
		ToolRoot: "/review/tools", Pair: "/original/vault/pair", OriginalRoot: "/original/media", Staged: "/target/staged", Reader: "/review/reader",
		ParentDevice: 1, ParentInode: 2, BackupTool: pin, Product: pin, Receipt: pin, Registration: pin, ReaderDigest: pin,
		Target: DSMRelocationTarget{pin, sha256.Sum256([]byte("/target/staged")), 3, 4, 5}}
	for i := range plan.ReadbackSHA256 {
		plan.ReadbackSHA256[i] = pin
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	approval := sha256.Sum256(append([]byte("happy:dsm:native-plan:v1\x00"), raw...))
	if !plan.valid(p, approval) {
		t.Fatal("exact independent pins refused")
	}
	for _, key := range []string{"roster", "tools", "reader", "pair", "owner", "epoch", "store", "target", "identity", "receipt", "mount"} {
		q := plan
		switch key {
		case "roster":
			q.ReadbackSHA256[1][0]++
		case "tools":
			q.ToolRoot += "/elsewhere"
		case "reader":
			q.Reader += "-other"
		case "pair":
			q.Pair += "-other"
		case "owner":
			q.Owner += "1"
		case "epoch":
			q.Epoch += "1"
		case "store":
			q.Store = "fs-" + strings.Repeat("4", 32)
		case "target":
			q.Staged += "-other"
		case "identity":
			q.Target.Installation[0]++
		case "receipt":
			q.Receipt[0]++
		case "mount":
			q.Target.MountID++
		}
		if q.valid(p, approval) {
			t.Fatal(key)
		}
	}
	if trustedDSMReviewTools(t.TempDir(), plan.ReadbackSHA256) {
		t.Fatal("user-writable tools")
	}
}

func TestDSMRelocationReadbackRoster(t *testing.T) {
	root := t.TempDir()
	var pins [7][32]byte
	for i, name := range dsmReadbackFiles() {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		raw := []byte("# " + name)
		if err := os.WriteFile(file, raw, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0644); err != nil {
			t.Fatal(err)
		}
		pins[i] = sha256.Sum256(raw)
	}
	if !matchesDSMReadback(root, pins) || trustedDSMReviewTools(root, pins) {
		t.Fatal("packaged bytes must match, but cannot establish system custody")
	}
	for i := range pins {
		drift := pins
		drift[i][0]++
		if matchesDSMReadback(root, drift) {
			t.Fatal(i)
		}
	}
	for _, name := range []string{"docker/__pycache__", "scripts/alternate.pyc", "packaging/unreviewed", "unexpected"} {
		extra := filepath.Join(root, name)
		if err := os.Mkdir(extra, 0755); err != nil {
			t.Fatal(err)
		}
		if matchesDSMReadback(root, pins) {
			t.Fatal(name)
		}
		if err := os.Remove(extra); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(root, dsmReadbackFiles()[0]), 0664); err != nil {
		t.Fatal(err)
	}
	if matchesDSMReadback(root, pins) {
		t.Fatal("writeable source")
	}
}

// The first child builds only synthetic private fixture directories. In the
// second child the production Python CLI, USTAR checks and staged byte reads
// are real; only the package account lookup and native catalog reply are fakes.
func TestDSMRelocationPythonPipe(t *testing.T) {
	base := os.Getenv("HAPPY_TEST_EXPORT_PARENT")
	if base == "" || os.Geteuid() == 0 {
		t.Skip("nonroot and an owned second test filesystem required")
	}
	box := t.TempDir()
	dest, err := os.MkdirTemp(base, "dsm-pipe-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dest)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	setup := exec.CommandContext(ctx, "/usr/bin/python3", "-IBS", "-c", `
import hashlib,json,os,pathlib,runpy,shutil,sys
m=runpy.run_path(sys.argv[1]+"/scripts/test-export-dsm-folder-copy.py")
f=m["Export"]()
f.setUp()
try:
    store,args=f.stage_for_check()
    home=pathlib.Path(sys.argv[2])
    stage=pathlib.Path(sys.argv[3])/"staged-media"
    shutil.copytree(store.parent,stage)
    vault=home/"vault"
    shutil.copytree(f.vault,vault)
    reader=home/"approved"
    shutil.copy2(f.copy.reader,reader)
    def pin(name):return list(bytes.fromhex(args[name]))
    print(json.dumps(dict(Owner=f.copy.binding["owner"],Epoch=f.copy.binding["epoch"],Store=f.copy.binding["store"],
        ToolRoot=sys.argv[1],Pair=str(vault/"export"),OriginalRoot=f.copy.original,Staged=str(stage),Reader=str(reader),
        ParentDevice=vault.stat().st_dev,ParentInode=vault.stat().st_ino,BackupTool=pin("tool_sha256"),
        Product=pin("binary_sha256"),Receipt=pin("receipt_sha256"),Registration=pin("registration_sha256"),
        ReaderDigest=pin("reader_sha256"),Target=dict(Installation=[1]*32,Directory=list(hashlib.sha256(os.fsencode(stage)).digest()),
        Device=stage.stat().st_dev,Inode=stage.stat().st_ino,MountID=int(args["staged_mount_id"])))))
finally:
    f.doCleanups()
`, root, box, dest)
	wire, err := setup.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture: %v %s", err, wire)
	}
	var plan DSMNativeReviewPlan
	if err = json.Unmarshal(wire, &plan); err != nil {
		t.Fatal(err)
	}
	launch := func(after string) *exec.Cmd {
		argv := append([]string{"-IBS", "-c", `
import hashlib,json,os,pwd,runpy,subprocess,sys
from unittest.mock import patch
sys.argv=sys.argv[1:]
m=runpy.run_path(sys.argv[0])
data=dict(version=1,blobs=[dict(id="b-"+"4"*32,bytes=5,sha256=hashlib.sha256(b"owned").hexdigest())])
reply=subprocess.CompletedProcess([],0,stdout=json.dumps(data).encode())
with patch.object(pwd,"getpwnam",return_value=pwd.getpwuid(os.getuid())),patch.object(subprocess,"run",return_value=reply):
    status=m["main"]()
if status:sys.exit(status)
` + after}, plan.argv()[1:]...)
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", argv...)
		cmd.Dir = "/"
		cmd.Env = []string{"LANG=C", "HOME=/nonexistent", "PATH=/usr/bin:/bin"}
		return cmd
	}
	if !plan.checkCommand(launch("")) {
		t.Fatal("Python V2 → Go readback")
	}
	other := plan
	other.Target.MountID++
	if other.checkCommand(launch("")) {
		t.Fatal("reply for different mount")
	}
	stale := launch("")
	stale.Args[3] = strings.Replace(stale.Args[3], "data=dict(version=", `m["main"].__globals__["native_readback"]=lambda: sys.stdin.buffer.read(33)[:0]+bytes(32)
data=dict(version=`, 1)
	if plan.checkCommand(stale) {
		t.Fatal("unrelated challenge")
	}
	if plan.checkCommand(launch("os.write(1,b'x')")) || plan.checkCommand(launch("os.write(2,b'x')")) || plan.checkCommand(launch("sys.exit(1)")) {
		t.Fatal("trailing output or nonzero exit")
	}
	path := filepath.Join(plan.Staged, "private-files-v1", "b-"+strings.Repeat("4", 32))
	if e := os.WriteFile(path, []byte("other"), 0600); e != nil {
		t.Fatal(e)
	}
	if plan.checkCommand(launch("")) {
		t.Fatal("changed stage")
	}
}

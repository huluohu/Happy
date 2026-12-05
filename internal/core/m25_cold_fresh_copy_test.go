//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type freshCopyWitness struct {
	origin      *LocalIdentity
	Main, Media [32]byte
	Receipt     folderTerminalReceiptProof
}

// The unique issuance path is the immediate continuation of a successful
// native terminal commit. Never derive a witness from cold readable bytes.
func commitFreshCopyOrigin(ctx context.Context, source *LocalIdentity, plan initialFolderGuardPlan, now time.Time, frame []byte) (*freshCopyWitness, error) {
	if err := commitFolderMainTerminalProof(ctx, source, plan, now, frame); err != nil {
		return nil, err
	}
	source.g.mu.Lock()
	defer source.g.mu.Unlock()
	if source.g.closed || !source.spent {
		return nil, fail("files_storage_unavailable")
	}
	raw, err := localRead(source.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	receipt, err := observeFolderTerminalProof(ctx, source.root)
	media := sha256.Sum256(frame)
	if err != nil || receipt.Job != plan.JobID || receipt.Plan != plan.PlanID || receipt.Status != "succeeded" ||
		receipt.Fingerprint != hex.EncodeToString(media[:]) {
		return nil, fail("files_storage_unavailable")
	}
	return &freshCopyWitness{source, sha256.Sum256(raw), media, receipt}, nil
}

func coldFreshCopyProof(ctx context.Context, source *LocalIdentity, targetPath string, want *freshCopyWitness) error {
	refuse := func() error { return fail("files_storage_unavailable") }
	if want == nil || want.origin != source {
		return refuse()
	}
	source.g.mu.Lock()
	defer source.g.mu.Unlock()
	if source.g.closed || !source.spent || ctx.Err() != nil {
		return refuse()
	}
	s := source.root
	held := func(dir string, root *os.Root, lock *os.File) bool {
		pinned, e := root.Stat(".")
		named, ne := os.Lstat(dir)
		actual, le := lock.Stat()
		lockNamed, found := root.Lstat("state.json.lock")
		return e == nil && ne == nil && le == nil && found == nil && os.SameFile(pinned, named) && privateFileDirectory(named) &&
			os.SameFile(actual, lockNamed) && localPrivateFile(lock, actual) && localCheckAncestry(dir, false) == nil
	}
	if !held(source.directory, s, source.g.lock) {
		return refuse()
	}
	state, e := localRead(s, "state.json", stateMaxBytes)
	defer clear(state)
	if e != nil || sha256.Sum256(state) != want.Main {
		return refuse()
	}
	marker, e := localRead(s, "state.json.identity-required", 128)
	if e != nil || string(marker) != identityMarker {
		return refuse()
	}
	if _, e = s.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	sourceReceipt, e := observeFolderTerminalProof(ctx, s)
	if e != nil || sourceReceipt != want.Receipt || sourceReceipt.Status != "succeeded" || sourceReceipt.Fingerprint != hex.EncodeToString(want.Media[:]) {
		return refuse()
	}
	// Acquire the actual owner-private read-only native adapter; no tar, generic
	// directory walk, arbitrary blob copying, runtime open, or cross-store write.
	sourceMediaPath := filepath.Join(source.directory, privateFileRootName)
	originDir, e := os.Lstat(sourceMediaPath)
	if e != nil {
		return refuse()
	}
	sourceMedia, e := OpenPrivateFileInspection(sourceMediaPath)
	if e != nil {
		return refuse()
	}
	im, e := sourceMedia.Load()
	closeErr := sourceMedia.Close()
	after, e2 := os.Lstat(sourceMediaPath)
	if e != nil || e2 != nil || closeErr != nil || !privateFileSame(originDir, after) ||
		!im.Identity.Present || im.Identity.SHA256 != want.Media || sha256.Sum256(im.Raw) != want.Media {
		return refuse()
	}
	stateAgain, e := localRead(s, "state.json", stateMaxBytes)
	defer clear(stateAgain)
	if e != nil || !bytes.Equal(stateAgain, state) || !held(source.directory, s, source.g.lock) || ctx.Err() != nil {
		return refuse()
	}

	target, e := openLocalPrivateInputRoot(targetPath)
	if e != nil {
		return refuse()
	}
	defer target.Close()
	originTop, e := s.Stat(".")
	candidateTop, ce := target.Stat(".")
	if e != nil || ce != nil || os.SameFile(originTop, candidateTop) {
		return refuse()
	}
	d, e := target.Open(".")
	if e != nil {
		return refuse()
	}
	defer d.Close()
	listed, e := d.Readdirnames(1)
	if len(listed) != 0 || !errors.Is(e, io.EOF) {
		return refuse()
	}
	// A lock only for the new empty fixture; not copied from source.
	lock, e := lockState(filepath.Join(targetPath, "state.json"))
	if e != nil {
		return refuse()
	}
	defer lock.Close()
	if !held(targetPath, target, lock) {
		return refuse()
	}
	writer, e := CreatePrivateFileStorage(filepath.Join(targetPath, privateFileRootName))
	if e != nil {
		return refuse()
	}
	stored, writeErr := writer.Commit(fb.ImageIdentity{}, im.Raw)
	writerErr := writer.Close()
	if writeErr != nil || writerErr != nil || !stored.Durable {
		return refuse()
	}
	writeOnce := func(name string, data []byte) error {
		file, e := target.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer file.Close()
		n, e := file.Write(data)
		if e != nil || n != len(data) {
			return refuse()
		}
		if e = file.Sync(); e != nil {
			return e
		}
		return file.Close()
	}
	if writeOnce("state.json.identity-required", marker) != nil || writeOnce("state.json", state) != nil || d.Sync() != nil {
		return refuse()
	}
	copied, e := observeFolderTerminalProof(ctx, target)
	targetMain, me := localRead(target, "state.json", stateMaxBytes)
	defer clear(targetMain)
	targetMarker, markerErr := localRead(target, "state.json.identity-required", 128)
	targetMedia, te := target.Lstat(filepath.Join(privateFileRootName, "index.json"))
	sourceIndex, se := s.Lstat(filepath.Join(privateFileRootName, "index.json"))
	sourceMain, sme := s.Lstat("state.json")
	targetMainInfo, tme := target.Lstat("state.json")
	if e != nil || me != nil || markerErr != nil || te != nil || se != nil || sme != nil || tme != nil || copied != want.Receipt ||
		!bytes.Equal(targetMain, state) || !bytes.Equal(targetMarker, marker) || os.SameFile(sourceIndex, targetMedia) || os.SameFile(sourceMain, targetMainInfo) ||
		!held(targetPath, target, lock) || !held(source.directory, s, source.g.lock) {
		return refuse()
	}
	return nil
}

func TestM25NativeColdFreshCopy(t *testing.T) {
	ctx := context.Background()
	g, p := fileInitializationGateway(t)
	g.Close()
	src, e := OpenLocalIdentity(g.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	b := initialFolderGuardBinding{p.Actor, p.IdentityEpoch, folderNativeID, "mi-" + strings.Repeat("3", 32)}
	frame := []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation))
	h := sha256.Sum256(frame)
	now := time.Now().UTC()
	plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, NewID(), NewID(), src.g.state.Version, src.g.state.Identity.Version(), p.AuthVersion, now.Add(-time.Second), now.Add(time.Minute), hex.EncodeToString(h[:])}
	want, e := commitFreshCopyOrigin(ctx, src, plan, now, frame)
	if e != nil || want == nil {
		t.Fatal("actual successful origin witness missing", e)
	}
	oldMain := privateTestBytes(t, g.path)
	receipt := want.Receipt
	dst := localPrivateDir(t)
	invalid := []freshCopyWitness{
		{origin: src, Main: sha256.Sum256([]byte("different state")), Media: want.Media, Receipt: want.Receipt},
		{origin: src, Main: want.Main, Media: sha256.Sum256([]byte("different media")), Receipt: want.Receipt},
		{origin: src, Main: want.Main, Media: want.Media},
	}
	for _, w := range invalid {
		if e = coldFreshCopyProof(ctx, src, dst, &w); e == nil {
			t.Fatal("mismatched or uncertain source copied")
		}
		if list, e := os.ReadDir(dst); e != nil || len(list) != 0 {
			t.Fatal("preflight subject wrote new target")
		}
	}
	occupied := localPrivateDir(t)
	privateTestWrite(t, filepath.Join(occupied, "existing"), []byte("not adopted"))
	alias := filepath.Join(localPrivateDir(t), "alias")
	if e = os.Symlink(occupied, alias); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{occupied, alias, src.directory} {
		if e = coldFreshCopyProof(ctx, src, path, want); e == nil {
			t.Fatal("existing/adopted destination accepted")
		}
	}
	if e = coldFreshCopyProof(ctx, src, dst, want); e != nil {
		t.Fatal(e)
	}
	if actual := privateTestBytes(t, filepath.Join(dst, privateFileRootName, "index.json")); !bytes.Equal(actual, frame) {
		t.Fatal("new physical copy changed logical incarnation")
	}
	if e = coldFreshCopyProof(ctx, src, dst, want); e == nil {
		t.Fatal("existing completed target overwritten")
	}
	if !bytes.Equal(oldMain, privateTestBytes(t, g.path)) || !bytes.Equal(oldMain, privateTestBytes(t, filepath.Join(dst, "state.json"))) {
		t.Fatal("whole canonical main bytes changed")
	}
	root, e := openLocalPrivateInputRoot(dst)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if got, e := observeFolderTerminalProof(ctx, root); e != nil || got != receipt {
		t.Fatal("new cold target inaccessible in proof inspector")
	}
	oldELF := os.Getenv("HAPPY_M25_OLD_ELF")
	if oldELF == "" {
		t.Fatal("exact old offline qualification input required")
	}
	const oldDigest = "4cf22902616a70f221a14e0b7142eeb225fb13417ce9a1a25e8a811ec1fd1b6f"
	elf := sha256.Sum256(privateTestBytes(t, oldELF))
	if hex.EncodeToString(elf[:]) != oldDigest {
		t.Fatal("old ELF mismatch")
	}
	command := exec.CommandContext(ctx, oldELF, "-data", dst, "-recovery-inspect", filepath.Join(dst, "state.json"))
	command.Dir = dst
	command.Env = []string{"HOME=" + dst, "LANG=C", "GOMAXPROCS=2"}
	out, e := command.Output()
	if e != nil || len(out) > 2048 {
		t.Fatal("historical refusal output unavailable")
	}
	var projection RecoveryInspection
	exact := RecoveryInspection{Mode: "read-only", Source: StateInspection{Format: "invalid"}, Candidate: StateInspection{Format: "invalid"}, EnrolledFence: true, Disposition: "source_unverifiable", Blockers: []string{"independent_authorization_required", "qualified_apply_unavailable", "source_identity_unverifiable", "candidate_invalid"}}
	expected, _ := json.Marshal(exact)
	if json.Unmarshal(out, &projection) != nil || !bytes.Equal(bytes.TrimSpace(out), expected) {
		t.Fatal("historical refusal widened output")
	}
	if !bytes.Equal(oldMain, privateTestBytes(t, filepath.Join(dst, "state.json"))) || !bytes.Equal(frame, privateTestBytes(t, filepath.Join(dst, privateFileRootName, "index.json"))) {
		t.Fatal("historical refusal changed copied bytes")
	}
	t.Log("seed and target exact cold receipt; new native inodes; wrong subjects untouched; old d404 reports invalid/invalid, no grant")
}

func TestM25UncertainOriginCannotMintColdCopyWitness(t *testing.T) {
	ctx := context.Background()
	g, p := fileInitializationGateway(t)
	g.Close()
	src, e := OpenLocalIdentity(g.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	b := initialFolderGuardBinding{p.Actor, p.IdentityEpoch, folderNativeID, "mi-" + strings.Repeat("4", 32)}
	frame := []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation))
	h := sha256.Sum256(frame)
	now := time.Now().UTC()
	plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, NewID(), NewID(), src.g.state.Version, src.g.state.Identity.Version(), p.AuthVersion, now.Add(-time.Second), now.Add(time.Minute), hex.EncodeToString(h[:])}
	sentinel := errors.New("owned terminal uncertainty")
	hits := 0
	src.fault = func(point string) error {
		if point == "state.after-rename" {
			hits++
			if hits == 2 {
				return sentinel
			}
		}
		return nil
	}
	witness, e := commitFreshCopyOrigin(ctx, src, plan, now, frame)
	if !errors.Is(e, sentinel) || witness != nil || hits != 2 {
		t.Fatal("uncertain original commit yielded witness")
	}
	// This failure is intentionally after replacement, so mere visibility of
	// the complete pair cannot mint the required continuation witness.
	if got, e := observeFolderTerminalProof(ctx, src.root); e != nil || got.Status != "succeeded" {
		t.Fatal("owned complete-but-uncertain pair not observed")
	}
	dst := localPrivateDir(t)
	if e = coldFreshCopyProof(ctx, src, dst, witness); e == nil {
		t.Fatal("uncertain origin was portable")
	}
	if entries, e := os.ReadDir(dst); e != nil || len(entries) != 0 {
		t.Fatal("uncertain source wrote target")
	}
}

//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// DSMNativeReviewPlan comes exclusively from an independently reviewed
// local installation plan. Never populate it or its approval from a request,
// the package vault, a child reply, or a stored owner session. Installation
// is the target's independently verified identity, not discovered here.
type DSMNativeReviewPlan struct {
	// In prepare-stage.py READBACK order, from the independently approved
	// package.tgz. Never fill these from the installed files at run time.
	ReadbackSHA256                                           [7][32]byte
	Owner, Epoch, Store                                      string
	ToolRoot, Pair, OriginalRoot, Staged, Reader             string
	ParentDevice, ParentInode                                uint64
	BackupTool, Product, Receipt, Registration, ReaderDigest [32]byte
	Target                                                   DSMRelocationTarget
}

func (plan DSMNativeReviewPlan) valid(p Principal, approved [32]byte) bool {
	if plan.Owner != p.Actor || plan.Epoch != p.IdentityEpoch || len(plan.Owner) != 64 || len(plan.Epoch) != 64 ||
		!frontendHex(plan.Owner, 32) || !frontendHex(plan.Epoch, 32) || len(plan.Store) != 35 || !strings.HasPrefix(plan.Store, "fs-") || !frontendHex(plan.Store[3:], 16) ||
		plan.ParentDevice == 0 || plan.ParentInode == 0 || plan.Target.Device == 0 || plan.Target.Inode == 0 || plan.Target.MountID == 0 || plan.Target.Directory != sha256.Sum256([]byte(plan.Staged)) {
		return false
	}
	for _, path := range []string{plan.ToolRoot, plan.Pair, plan.OriginalRoot, plan.Staged, plan.Reader} {
		if len(path) > 4096 || !utf8.ValidString(path) || path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n\t") {
			return false
		}
	}
	for _, hash := range [][32]byte{plan.BackupTool, plan.Product, plan.Receipt, plan.Registration, plan.ReaderDigest, plan.Target.Installation} {
		if hash == ([32]byte{}) {
			return false
		}
	}
	if plan.ReadbackSHA256[2] != plan.BackupTool {
		return false
	}
	for _, pin := range plan.ReadbackSHA256 {
		if pin == ([32]byte{}) {
			return false
		}
	}
	raw, e := json.Marshal(plan)
	return e == nil && sha256.Sum256(append([]byte("happy:dsm:native-plan:v1\x00"), raw...)) == approved
}

func dsmReadbackFiles() [7]string {
	return [7]string{"scripts/export-dsm-folder-copy.py", "scripts/verify-native-folder-copy.py",
		"packaging/native/synology/backup-pair.py", "docker/cold-storage-pair.py",
		"docker/restore-cold-volume.py", "docker/stage-cold-restore.py", "docker/verify-cold-backup.py"}
}

// After system custody has been checked: exact files, no additional import
// sources, bytecode caches or unbounded directory reads.
func matchesDSMReadback(root string, pins [7][32]byte) bool {
	for dir, count := range map[string]int{"": 3, "scripts": 2, "docker": 4, "packaging": 1, "packaging/native": 1, "packaging/native/synology": 1} {
		f, err := os.Open(filepath.Join(root, dir))
		if err != nil {
			return false
		}
		names, err := f.Readdirnames(count + 1)
		if f.Close() != nil || err != nil || len(names) != count {
			return false
		}
	}
	for i, name := range dsmReadbackFiles() {
		file := filepath.Join(root, name)
		info, err := os.Lstat(file)
		if err != nil || info.Mode() != 0644 || info.Size() <= 0 || info.Size() > 65536 || !singleLink(info) {
			return false
		}
		f, err := os.Open(file)
		if err != nil {
			return false
		}
		opened, statErr := f.Stat()
		raw, readErr := io.ReadAll(io.LimitReader(f, 65537))
		if f.Close() != nil || statErr != nil || !os.SameFile(info, opened) || readErr != nil || int64(len(raw)) != info.Size() || sha256.Sum256(raw) != pins[i] {
			return false
		}
	}
	return true
}

// All Python sources and import directories must be administered by the
// system, not writable by the package account. Python itself and its stdlib
// belong to the trusted DSM host. This is not an installer.
func trustedDSMReviewTools(root string, pins [7][32]byte) bool {
	for _, name := range dsmReadbackFiles() {
		f, ok := dsmSystemFile(filepath.Join(root, name), 0644, 65536)
		if !ok || f.Close() != nil {
			return false
		}
	}
	return matchesDSMReadback(root, pins) && dsmInterpreter()
}

func (plan DSMNativeReviewPlan) fields() [13]string {
	hexOf := func(v [32]byte) string { return hex.EncodeToString(v[:]) }
	return [13]string{plan.Pair, fmt.Sprintf("%d:%d", plan.ParentDevice, plan.ParentInode), hexOf(plan.BackupTool), hexOf(plan.Product),
		hexOf(plan.Receipt), hexOf(plan.Registration), plan.OriginalRoot, plan.Staged, fmt.Sprintf("%d:%d", plan.Target.Device, plan.Target.Inode),
		fmt.Sprint(plan.Target.MountID), plan.Reader, hexOf(plan.ReaderDigest), plan.Store}
}

func (plan DSMNativeReviewPlan) argv() []string {
	fields := plan.fields()
	args := []string{"-IBS", filepath.Join(plan.ToolRoot, "scripts/export-dsm-folder-copy.py"), "--confirm", "check-staged-media-v2", "--native-readback"}
	for i, flag := range []string{"pair", "parent-id", "tool-sha256", "binary-sha256", "receipt-sha256", "registration-sha256", "original-media-root", "staged-media", "staged-media-id", "staged-mount-id", "reader", "reader-sha256"} {
		args = append(args, "--"+flag, fields[i])
	}
	return args
}

type dsmSilentPipe struct{}

func (dsmSilentPipe) Write([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type dsmPipeResult struct {
	data [32]byte
	n    int
}

func (r *dsmPipeResult) Write(p []byte) (int, error) {
	if len(p) > len(r.data)-r.n {
		return 0, io.ErrShortWrite
	}
	n := copy(r.data[r.n:], p)
	r.n += n
	return n, nil
}

// Non-file stdin/stdout make os/exec allocate two private anonymous pipes.
// Run waits for both the child's exit and output EOF. No session, credential,
// caller-provided descriptor or raw receipt crosses this channel.
func (plan DSMNativeReviewPlan) checkCommand(cmd *exec.Cmd) bool {
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return false
	}
	hash := sha256.New()
	hash.Write([]byte("happy:dsm:readback:v1\x00"))
	hash.Write(nonce[:])
	for _, field := range plan.fields() {
		hash.Write([]byte(field))
		hash.Write([]byte{0})
	}
	var out dsmPipeResult
	cmd.Stdin, cmd.Stdout = bytes.NewReader(nonce[:]), &out
	cmd.Stderr = dsmSilentPipe{}
	cmd.WaitDelay = time.Second
	return cmd.Run() == nil && out.n == 32 && bytes.Equal(out.data[:], hash.Sum(nil))
}

func (plan DSMNativeReviewPlan) observe(ctx context.Context) (DSMRelocationInput, error) {
	var empty DSMRelocationInput
	bad := fileError("files_storage_unavailable")
	if ctx.Err() != nil || !plan.trustedRuntime() {
		return empty, bad
	}
	read := func() ([]byte, error) { return readLocalPrivateInput(filepath.Join(plan.Pair, "receipt.json"), 24<<10) }
	raw, e := read()
	if e != nil {
		return empty, bad
	}
	in := DSMRelocationInput{ReceiptJSON: raw, Receipt: plan.Receipt, Registration: plan.Registration, Store: plan.Store, Target: plan.Target}
	if _, ok := in.checkedReceipt(); !ok {
		return empty, bad
	}
	in.stagedPath = plan.Staged
	in.staged = dsmOpenRoot(in.stagedPath)
	if in.staged == nil {
		return empty, bad
	}
	handoff := false
	defer func() {
		if !handoff {
			in.staged.Close()
		}
	}()
	if _, ok := in.stagedIdentity(); !ok {
		return empty, bad
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", plan.argv()...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin", "HOME=/nonexistent"}
	if !plan.checkCommand(cmd) || ctx.Err() != nil || !plan.trustedRuntime() {
		return empty, bad
	}
	again, e := read()
	if e != nil || !bytes.Equal(raw, again) {
		return empty, bad
	}
	if _, ok := in.stagedIdentity(); !ok {
		return empty, bad
	}
	handoff = true
	return in, nil
}

// ReviewNativeDSMRelocation binds a fixed local plan to a current principal.
// The approval is SHA-256("happy:dsm:native-plan:v1\x00" || json.Marshal(plan)),
// held independently by the native caller. Neither this hash nor a child
// digest authenticates the owner. A match only completes read-only review.
func (g *Gateway) ReviewNativeDSMRelocation(ctx context.Context, p Principal, plan DSMNativeReviewPlan, approved [32]byte, prompt func(DSMRelocationReview) string) error {
	if !plan.valid(p, approved) {
		return fileError("files_forbidden")
	}
	return g.ReviewDSMRelocation(ctx, p, plan.observe, prompt)
}

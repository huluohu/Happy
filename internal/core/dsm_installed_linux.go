//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

// Never a CLI option, environment variable, archive member or HTTP parameter.
// Both files are installed outside the package by the system administrator.
// The independent approval is the lowercase native-plan digest plus one LF.
const dsmReadbackPlan = "/etc/happy/dsm-readback-v1/plan.json"
const dsmReadbackApproval = "/etc/happy/dsm-readback-v1.approved-sha256"

type InstalledDSMReadback struct {
	g        *Gateway
	plan     DSMNativeReviewPlan
	approval [32]byte
}

// An initial path match is only a filter. Require system custody to /,
// no writable package path components, and exact executable inode and hash.
func dsmSystemFile(path string, mode os.FileMode, limit int64) (*os.File, bool) {
	if !dsmSystemAncestors(path) {
		return nil, false
	}
	st, e := os.Lstat(path)
	if e != nil || st.Mode() != mode || !singleLink(st) || st.Size() < 1 || st.Size() > limit {
		return nil, false
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || mode == 0640 && int(owner.Gid) != os.Getegid() {
		return nil, false
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, false
	}
	got, e := f.Stat()
	if e != nil || !os.SameFile(st, got) || !dsmNoAppWrite(f) {
		f.Close()
		return nil, false
	}
	return f, true
}

func dsmSystemInput(path string, limit int64) []byte {
	f, ok := dsmSystemFile(path, 0640, limit)
	if !ok {
		return nil
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if f.Close() != nil || e != nil || int64(len(raw)) > limit {
		return nil
	}
	return raw
}

func parseDSMInstallation(raw, pin []byte, exe string) (DSMNativeReviewPlan, [32]byte, bool) {
	var plan DSMNativeReviewPlan
	var empty DSMNativeReviewPlan
	var zero [32]byte
	if len(raw) > 32<<10 || len(pin) != 65 || json.Unmarshal(raw, &plan) != nil {
		return empty, zero, false
	}
	canonical, e := json.Marshal(plan)
	approved := sha256.Sum256(append([]byte("happy:dsm:native-plan:v1\x00"), canonical...))
	target := filepath.Dir(filepath.Dir(exe))
	if e != nil || !bytes.Equal(append(canonical, '\n'), raw) || string(pin) != hex.EncodeToString(approved[:])+"\n" ||
		plan.Reader != exe || plan.ToolRoot != filepath.Join(target, "share/happy/readback-v1") ||
		!plan.valid(Principal{Actor: plan.Owner, IdentityEpoch: plan.Epoch}, approved) {
		return empty, zero, false
	}
	return plan, approved, true
}

func (g *Gateway) InstalledDSMReadback() *InstalledDSMReadback {
	if g == nil || !regexp.MustCompile(`^/volume[1-9][0-9]*/@appdata/Happy/happy/state\.json$`).MatchString(g.path) ||
		os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() == 0 || os.Getgid() != os.Getegid() {
		return nil
	}
	exe, e := os.Executable()
	if e != nil || !regexp.MustCompile(`^/volume[1-9][0-9]*/@appstore/Happy/bin/happy$`).MatchString(exe) {
		return nil
	}
	plan, pin, ok := parseDSMInstallation(dsmSystemInput(dsmReadbackPlan, 32<<10), dsmSystemInput(dsmReadbackApproval, 65), exe)
	if !ok || !trustedDSMReviewTools(plan.ToolRoot, plan.ReadbackSHA256) {
		return nil
	}
	f, ok := dsmSystemFile(exe, 0755, 64<<20)
	if !ok {
		return nil
	}
	defer f.Close()
	// A reusable mount ID is insufficient even for this read-only entry.
	if _, ok := dsmMountOf(f); !ok {
		return nil
	}
	self, e := os.Stat("/proc/self/exe")
	opened, err := f.Stat()
	if e != nil || err != nil || !os.SameFile(self, opened) {
		return nil
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (64<<20)+1))
	if e != nil || n != opened.Size() || !bytes.Equal(h.Sum(nil), plan.ReaderDigest[:]) {
		return nil
	}
	return &InstalledDSMReadback{g, plan, pin}
}

func (d *InstalledDSMReadback) Eligible(p Principal) bool {
	return d != nil && d.g != nil && d.g.relocationOwner(p) && d.plan.valid(p, d.approval)
}

func (d *InstalledDSMReadback) Review(ctx context.Context, p Principal, prompt func(DSMRelocationReview) string) error {
	if !d.Eligible(p) || prompt == nil {
		return fileError("files_forbidden")
	}
	observe := func(ctx context.Context) (DSMRelocationInput, error) {
		if !d.current() {
			return DSMRelocationInput{}, fileError("files_forbidden")
		}
		return d.plan.observe(ctx)
	}
	if e := d.g.ReviewDSMRelocation(ctx, p, observe, prompt); e != nil || !d.current() {
		return fileError("files_forbidden")
	}
	return nil
}

func (d *InstalledDSMReadback) current() bool {
	plan, pin, ok := parseDSMInstallation(dsmSystemInput(dsmReadbackPlan, 32<<10), dsmSystemInput(dsmReadbackApproval, 65), d.plan.Reader)
	return ok && pin == d.approval && plan == d.plan
}

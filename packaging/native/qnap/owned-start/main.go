package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var shaRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
var bootRE = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type review struct {
	Format string  `json:"format"`
	UID    int     `json:"uid"`
	GID    int     `json:"gid"`
	Boot   string  `json:"boot"`
	Roots  [3]root `json:"roots"` // package, application data, independent user-files
}
type plan struct {
	Format     string `json:"format"`
	Identity   review `json:"identity"`
	ProductSHA string `json:"productSHA256"`
	PolicySHA  string `json:"policySHA256"`
	StateSHA   string `json:"stateSHA256"`
	MarkerSHA  string `json:"markerSHA256"`
}
type inspectionRow struct {
	Format     string `json:"format"`
	Schema     int    `json:"schema"`
	Services   int    `json:"services"`
	Enabled    int    `json:"enabledServices"`
	Unresolved int    `json:"unresolvedJobs"`
}
type inspection struct {
	Mode        string        `json:"mode"`
	Source      inspectionRow `json:"source"`
	Candidate   inspectionRow `json:"candidate"`
	Fence       bool          `json:"enrolledFence"`
	Pending     bool          `json:"pendingJournal"`
	Disposition string        `json:"disposition"`
	Blockers    []string      `json:"blockers"`
	Grant       bool          `json:"grantIssued"`
	Apply       bool          `json:"applyAvailable"`
}

func decode(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("extra JSON")
	}
	return nil
}

// inspectionObject checks exact field presence and spelling before typed
// decoding. A missing, null or last-wins duplicate field cannot supply
// affirmative evidence of a stopped, unchanged inspection.
func inspectionObject(d *json.Decoder, required []string) (map[string]json.RawMessage, bool) {
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(required))
	for d.More() {
		name, err := d.Token()
		key, ok := name.(string)
		if err != nil || !ok || len(fields) >= len(required) {
			return nil, false
		}
		known := false
		for _, want := range required {
			if key == want {
				known = true
				break
			}
		}
		if _, exists := fields[key]; !known || exists {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	end, err := d.Token()
	return fields, err == nil && end == json.Delim('}') && len(fields) == len(required) && d.Decode(new(any)) == io.EOF
}

func admitInspection(raw []byte) error {
	bad := errors.New("product inspection invalid")
	if len(raw) == 0 || len(raw) > 16384 {
		return bad
	}
	outer, ok := inspectionObject(json.NewDecoder(bytes.NewReader(raw)), []string{
		"mode", "source", "candidate", "enrolledFence", "pendingJournal",
		"disposition", "blockers", "grantIssued", "applyAvailable",
	})
	if !ok {
		return bad
	}
	for _, role := range []string{"source", "candidate"} {
		if _, ok := inspectionObject(json.NewDecoder(bytes.NewReader(outer[role])),
			[]string{"format", "schema", "services", "enabledServices", "unresolvedJobs"}); !ok {
			return bad
		}
	}
	var v inspection
	if err := decode(raw, &v); err != nil {
		return bad
	}
	s := v.Source
	if v.Mode != "read-only" || v.Source != v.Candidate || s.Format != "enrolled" || !v.Fence || v.Pending ||
		v.Disposition != "enrolled_backup_untrusted" || v.Grant || v.Apply ||
		s.Enabled < 0 || s.Services < s.Enabled || s.Unresolved < 0 || s.Unresolved > 10000 {
		return errors.New("exact owner state is not restart-admissible")
	}
	switch s.Schema {
	// Keep this closed set aligned with the current product's
	// enrolledStateSchema. The held helper must not guess future schemas
	// or admit retired gaps in persisted formats.
	case 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
		16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
		31, 32, 33, 34, 35, 36:
	default:
		return errors.New("unknown enrolled state schema")
	}
	want := map[string]bool{"independent_authorization_required": true,
		"qualified_apply_unavailable": true, "candidate_identity_not_authority": true}
	if s.Unresolved > 0 {
		want["unresolved_jobs"] = true
	}
	for _, b := range v.Blockers {
		if !want[b] {
			return errors.New("unexpected owner-state blocker")
		}
		delete(want, b)
	}
	if len(want) != 0 {
		return errors.New("missing owner-state blocker")
	}
	return nil
}
func secureOwner(uid int, mode uint32, owner uint32, want uint32) bool {
	return uid > 0 && uint32(uid) == owner && mode&07777 == want
}
func openChild(parent *os.File, name string, mode uint32, owner int) (*os.File, error) {
	return openChildWithRead(parent, name, mode, owner, readPinnedChild)
}

func readPinnedChild(handle *os.File) (*os.File, error) {
	// This follows only the kernel link to the still-held ordinary file.
	fd, err := syscall.Open(fmt.Sprintf("/proc/self/fd/%d", handle.Fd()),
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), handle.Name()), nil
}

func openChildWithRead(parent *os.File, name string, mode uint32, owner int, openRead func(*os.File) (*os.File, error)) (*os.File, error) {
	if name == "" || strings.Contains(name, "/") {
		return nil, errors.New("invalid child name")
	}
	// A nonblocking data open can still act on a device. Admit the object and
	// mount from a path-only descriptor before any data open.
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	handle := os.NewFile(uintptr(fd), name)
	defer handle.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 || st.Mode&07777 != mode || (owner >= 0 && st.Uid != uint32(owner)) ||
		(owner < 0 && st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
		return nil, errors.New("unexpected package or state file custody")
	}
	parentMount, pe := mntFD(parent)
	childMount, ce := mntFD(handle)
	if pe != nil || ce != nil || parentMount != childMount {
		return nil, errors.New("cross-mounted package or state file")
	}
	data, err := openRead(handle)
	if err != nil {
		return nil, err
	}
	var read syscall.Stat_t
	gotMount, me := mntFD(data)
	if syscall.Fstat(int(data.Fd()), &read) != nil || me != nil || gotMount != childMount ||
		read.Dev != st.Dev || read.Ino != st.Ino || read.Mode != st.Mode ||
		read.Nlink != st.Nlink || read.Uid != st.Uid || read.Gid != st.Gid ||
		read.Size != st.Size || read.Ctim != st.Ctim || read.Mtim != st.Mtim {
		data.Close()
		return nil, errors.New("package or state file custody changed while opening")
	}
	return data, nil
}
func hashFD(f *os.File, cap int64) (string, error) {
	if _, err := f.Seek(0, 0); err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, cap+1))
	if err != nil || n <= 0 || n > cap {
		return "", errors.New("file exceeds verification bound")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func pinExecutable(source *os.File, want string) (*os.File, error) {
	fd, err := unix.MemfdCreate("qnap-pinned-offline-happy", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, errors.New("immutable executable check not supported")
	}
	image := os.NewFile(uintptr(fd), "immutable-offline-product")
	defer func() {
		if image != nil {
			image.Close()
		}
	}()
	const cap = 96 << 20
	n, err := io.Copy(image, io.LimitReader(source, cap+1))
	if err != nil || n <= 0 || n > cap {
		return nil, errors.New("bounded product image copy not possible")
	}
	if err := image.Chmod(0500); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(image.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		return nil, errors.New("released product bytes cannot be sealed")
	}
	found, err := hashFD(image, cap)
	if err != nil || found != want {
		return nil, errors.New("product artifact is not the reviewed executable")
	}
	result := image
	image = nil
	return result, nil
}

type roleOwner struct{ uid, gid, mode uint32 }

func rootOwner(f *os.File) (roleOwner, error) {
	var s syscall.Stat_t
	e := syscall.Fstat(int(f.Fd()), &s)
	return roleOwner{s.Uid, s.Gid, s.Mode}, e
}

func recheckRole(path string, held *os.File, expected root, owner roleOwner, rows map[uint64]mount) error {
	matches := func(f *os.File) bool {
		got, e := observe(f, path, rows)
		creds, statErr := rootOwner(f)
		return e == nil && statErr == nil && got == expected && creds == owner
	}
	if !matches(held) {
		return errors.New("held package, app or user-file directory identity changed")
	}
	current, err := openDir(path)
	if err != nil {
		return errors.New("named package, app or user-file directory changed")
	}
	defer current.Close()
	if !matches(current) {
		return errors.New("reopened package, app or user-file directory identity differs")
	}
	return nil
}

func identity(paths [3]string) (review, error) {
	who := review{Format: rootsFormat, UID: os.Geteuid(), GID: os.Getegid()}
	if who.UID <= 0 || who.GID <= 0 {
		return review{}, errors.New("must run under exact nonroot package owner")
	}
	if err := liveCustody(who.UID, who.GID); err != nil {
		return review{}, err
	}
	groups, err := os.Getgroups()
	if err != nil {
		return review{}, errors.New("package group custody not observable")
	}
	for _, gid := range groups {
		if gid != who.GID {
			return review{}, errors.New("unexpected supplementary package group")
		}
	}
	original, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	who.Boot = strings.TrimSpace(string(original))
	if err != nil || !bootRE.MatchString(who.Boot) {
		return review{}, errors.New("boot identity unavailable")
	}
	rows, err := mounts()
	if err != nil {
		return review{}, err
	}
	var held [3]*os.File
	var owners [3]roleOwner
	for i, p := range paths {
		f, e := openDir(p)
		if e != nil {
			return review{}, errors.New("role directory missing or symbolic")
		}
		defer f.Close()
		held[i] = f
		who.Roots[i], e = observe(f, p, rows)
		owner, statErr := rootOwner(f)
		if e != nil || statErr != nil {
			return review{}, errors.New("cannot resolve role mount identity")
		}
		owners[i] = owner
		if i == 0 {
			if (owner.uid != 0 && int(owner.uid) != who.UID) || owner.mode&0022 != 0 {
				return review{}, errors.New("unsafe package target owner or mode")
			}
		} else if !secureOwner(who.UID, owner.mode, owner.uid, 0700) {
			return review{}, errors.New("durable role must be private and owned by package UID")
		}
	}
	if err := separate(who.Roots); err != nil {
		return review{}, err
	}
	// All role handles stay live through a second observation. Compare
	// identity and ownership, not the contents or timestamps of user files.
	rows, err = mounts()
	if err != nil {
		return review{}, err
	}
	for i, p := range paths {
		if err := recheckRole(p, held[i], who.Roots[i], owners[i], rows); err != nil {
			return review{}, err
		}
	}
	return who, nil
}

type boundBuffer struct{ bytes.Buffer }

func (b *boundBuffer) Write(p []byte) (int, error) {
	if len(p) > 16384-b.Len() {
		return 0, errors.New("product inspection too large")
	}
	return b.Buffer.Write(p)
}
func validateReviewedIdentity(p plan) error {
	if p.Format != reviewFormat || p.Identity.Format != rootsFormat ||
		p.Identity.UID <= 0 || p.Identity.UID != os.Geteuid() || p.Identity.GID <= 0 || p.Identity.GID != os.Getegid() ||
		!shaRE.MatchString(p.ProductSHA) || !shaRE.MatchString(p.PolicySHA) ||
		!shaRE.MatchString(p.StateSHA) || !shaRE.MatchString(p.MarkerSHA) ||
		separate(p.Identity.Roots) != nil {
		return errors.New("invalid reviewed launch identity")
	}
	return nil
}

func checkStart(p plan) error {
	// Child inherits credentials from the verified calling thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := validateReviewedIdentity(p); err != nil {
		return err
	}
	paths := [3]string{p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path}
	now, err := identity(paths)
	if err != nil || now != p.Identity {
		return errors.New("reviewed mount identity changed or unavailable")
	}
	data, err := openDir(paths[1])
	if err != nil {
		return err
	}
	defer data.Close()
	currentMounts, err := mounts()
	if err != nil {
		return err
	}
	got, err := observe(data, paths[1], currentMounts)
	if err != nil || got != now.Roots[1] {
		return errors.New("reopened state directory differs")
	}
	pkg, err := openDir(paths[0])
	if err != nil {
		return err
	}
	defer pkg.Close()
	got, err = observe(pkg, paths[0], currentMounts)
	if err != nil || got != now.Roots[0] {
		return errors.New("reopened package target differs")
	}
	binFd, err := syscall.Openat(int(pkg.Fd()), "bin", dirFlags, 0)
	if err != nil {
		return err
	}
	bin := os.NewFile(uintptr(binFd), "bin")
	defer bin.Close()
	var st syscall.Stat_t
	if syscall.Fstat(binFd, &st) != nil || st.Mode&0022 != 0 || (st.Uid != 0 && st.Uid != uint32(now.UID)) {
		return errors.New("unowned package binary directory")
	}
	binMount, err := mntFD(bin)
	if err != nil || binMount != got.ID {
		return errors.New("package binary directory crosses mount")
	}
	product, err := openChild(bin, "happy", 0755, -1)
	if err != nil {
		return err
	}
	defer product.Close()
	sealed, err := pinExecutable(product, p.ProductSHA)
	if err != nil {
		return err
	}
	defer sealed.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "-data", paths[1], "-recovery-inspect",
		filepath.Join(paths[1], "state.json"), "-listen", "deliberately-not-a-listener")
	command.ExtraFiles = []*os.File{sealed}
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/nonexistent"}
	command.Dir = "/"
	var out, stderr boundBuffer
	command.Stdout = &out
	command.Stderr = &stderr
	err = withOwnerFiles(paths[1], data, now.UID,
		ownerPins{State: p.StateSHA, Marker: p.MarkerSHA, Policy: p.PolicySHA}, func() error {
			if err := liveCustody(now.UID, now.GID); err != nil {
				return err
			}
			if command.Run() != nil || stderr.Len() != 0 {
				return errors.New("exact offline product inspection did not complete")
			}
			return admitInspection(out.Bytes())
		})
	if err != nil {
		return err
	}
	again, err := identity(paths)
	if err != nil || again != now {
		return errors.New("mount identity changed during offline inspection")
	}
	return nil
}
func run(args []string) error {
	if len(args) > 0 && args[0] == "--check-removal-lease-as" {
		return checkRemovalLease(args[1:])
	}
	if len(args) > 0 && args[0] == "--supervise-local-as" {
		return runQNAPLocalSupervisor(args[1:], os.Stdin, os.Stdout)
	}
	return runWithReview(args, os.Stdout, checkStart)
}

const ownerPreconditionReceipt = "reviewed_owner_start_precondition_verified_no_service_started\n"

func runWithReview(args []string, stdout io.Writer, inspect func(plan) error) error {
	switch {
	case len(args) == 4 && args[0] == "--observe":
		out, err := identity([3]string{args[1], args[2], args[3]})
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(out)
	case len(args) == 5 && args[0] == "--check-start-as":
		return checkWithApprovedPackageActor(args[1], args[2], args[3], args[4], stdout, inspect)
	case len(args) == 3 && args[0] == "--check-start":
		cfgPath, pin := args[1], args[2]
		if !canonical(cfgPath) || !shaRE.MatchString(pin) {
			return errors.New("review SHA or path is invalid")
		}
		dir, err := openDir(filepath.Dir(cfgPath))
		if err != nil {
			return err
		}
		defer dir.Close()
		cfg, err := openChild(dir, filepath.Base(cfgPath), 0600, -1)
		if err != nil {
			return err
		}
		defer cfg.Close()
		b, err := io.ReadAll(io.LimitReader(cfg, 16385))
		sum := sha256.Sum256(b)
		if err != nil || len(b) > 16384 || hex.EncodeToString(sum[:]) != pin {
			return errors.New("review bytes do not match")
		}
		var plan plan
		if err := decode(b, &plan); err != nil {
			return errors.New("invalid review")
		}
		canonicalBytes, _ := json.Marshal(plan)
		if !bytes.Equal(b, append(canonicalBytes, '\n')) {
			return errors.New("noncanonical review")
		}
		if err := inspect(plan); err != nil {
			return err
		}
		n, err := io.WriteString(stdout, ownerPreconditionReceipt)
		if err == nil && n != len(ownerPreconditionReceipt) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return fmt.Errorf("owner precondition receipt unavailable: %w", err)
		}
		return nil
	default:
		return errors.New("usage: --observe PACKAGE APP USERFILES | --check-start REVIEW SHA256 | --check-start-as ACTOR ACTOR_SHA256 REVIEW REVIEW_SHA256")
	}
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--qdk-serve-local-as" {
		if err := runQDKManager(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--qdk-launch-local-as" {
		runQDKActorMain(os.Args[2:])
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "--qdk-action-as" {
		os.Exit(qdkClient(os.Args[2:]))
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
}

//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"happy.local/happy/internal/core"
)

const ordinaryHostGrantRecord = "frp-ordinary-host-grant-v1.json"
const ordinaryHostGrantMax = 16 << 10

var errOrdinaryHostGrantPublish = errors.New("frp_ordinary_host_grant_publication_unconfirmed")

type ordinaryHostDirectory struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

func ordinaryHostIdentity(info os.FileInfo) (ordinaryHostDirectory, bool) {
	if info == nil || !info.IsDir() {
		return ordinaryHostDirectory{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 {
		return ordinaryHostDirectory{}, false
	}
	return ordinaryHostDirectory{uint64(st.Dev), uint64(st.Ino), st.Uid, st.Gid}, true
}

func exactOrdinaryHostPath(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && s != "/" &&
		len(s) <= 4096 && !strings.ContainsAny(s, "\x00\r\n")
}

// The root-managed side stores only the SHA of this app-private descriptor.
// No credential data, private path or port is published outside its custody.
type ordinaryHostGrant struct {
	Version        int                   `json:"version"`
	Data           string                `json:"data"`
	Directory      ordinaryHostDirectory `json:"directory"`
	ManagementPort int                   `json:"managementPort"`
	Profile        string                `json:"profile"`
	ProfileSHA     string                `json:"profileSHA256"`
	BinarySHA      string                `json:"clientSHA256"`
}

func ordinaryHostGrantKey(data string) string {
	hash := sha256.Sum256([]byte("happy-frp-ordinary-host-grant-v1\x00" + data))
	return "frp-ordinary-grant-" + hex.EncodeToString(hash[:]) + ".sha256"
}

// Used by both roles, so the privileged tool never follows a service-owned
// symlink or reads a device/FIFO. The containing directory is independently
// opened only after checking the canonical deployment path.
func readOrdinaryHostFile(root *os.Root, name string, uid uint32, mode os.FileMode, limit int64) ([]byte, error) {
	if root == nil {
		return nil, nil
	}
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errOrdinaryHostGrant
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode() != mode || before.Size() < 1 || before.Size() > limit {
		return nil, errOrdinaryHostGrant
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Nlink != 1 {
		return nil, errOrdinaryHostGrant
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, afterErr := root.Lstat(name)
	if err != nil || afterErr != nil || int64(len(raw)) != before.Size() ||
		!os.SameFile(before, after) || before.Mode() != after.Mode() ||
		!before.ModTime().Equal(after.ModTime()) {
		clear(raw)
		return nil, errOrdinaryHostGrant
	}
	return raw, nil
}

func readOrdinaryHostGrant(data, installation *os.Root, path string, hostUID uint32) (*ordinaryHostGrant, error) {
	pin, err := readOrdinaryHostFile(installation, ordinaryHostGrantKey(path), hostUID, 0444, 65)
	if err != nil {
		return nil, err
	}
	var raw []byte
	var identity ordinaryHostDirectory
	if data != nil {
		info, e := data.Stat(".")
		var ok bool
		identity, ok = ordinaryHostIdentity(info)
		if e != nil || !ok || info.Mode().Perm() != 0700 {
			return nil, errOrdinaryHostGrant
		}
		raw, err = readOrdinaryHostFile(data, ordinaryHostGrantRecord, identity.UID, 0600, ordinaryHostGrantMax)
		if err != nil {
			return nil, err
		}
	}
	if len(raw) == 0 && len(pin) == 0 {
		return nil, nil
	}
	sum := sha256.Sum256(raw)
	var grant ordinaryHostGrant
	if len(raw) == 0 || !bytes.Equal(pin, []byte(hex.EncodeToString(sum[:])+"\n")) ||
		exactOrdinaryObject(raw, &grant, "version", "data", "directory", "managementPort", "profile", "profileSHA256", "clientSHA256") != nil ||
		grant.Version != 1 || grant.Data != path || grant.Directory != identity ||
		grant.ManagementPort < 1024 || grant.ManagementPort > 65535 ||
		!exactOrdinaryHostPath(grant.Profile) || !frpLocalDigest.MatchString(grant.ProfileSHA) ||
		!frpLocalDigest.MatchString(grant.BinarySHA) {
		return nil, errOrdinaryHostGrant
	}
	return &grant, nil
}

// No production alternate root or environment override. The root-owned gate
// is adjacent to the already pinned, fixed native package binary.
func ordinaryHostInstallation() (*os.Root, error) {
	for _, dir := range []string{"/usr/local", "/usr/local/libexec", filepath.Dir(managedFRPVisitorBinary)} {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		id, ok := ordinaryHostIdentity(info)
		if !ok || id.UID != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, errOrdinaryHostGrant
		}
	}
	return os.OpenRoot(filepath.Dir(managedFRPVisitorBinary))
}

func loadOrdinaryHostGrant(data string) (*ordinaryHostGrant, error) {
	path, err := filepath.Abs(data)
	if err != nil {
		return nil, errOrdinaryHostGrant
	}
	appName := filepath.Join(path, ordinaryHostGrantRecord)
	hostName := filepath.Join(filepath.Dir(managedFRPVisitorBinary), ordinaryHostGrantKey(path))
	_, appErr := os.Lstat(appName)
	_, hostErr := os.Lstat(hostName)
	if errors.Is(appErr, os.ErrNotExist) && errors.Is(hostErr, os.ErrNotExist) {
		return nil, nil
	}
	if appErr != nil || hostErr != nil || !exactOrdinaryHostPath(path) {
		return nil, errOrdinaryHostGrant
	}
	named, err := filepath.EvalSymlinks(path)
	if err != nil || named != path {
		return nil, errOrdinaryHostGrant
	}
	d, err := ordinaryHostPrivateDirectory(path, uint32(os.Geteuid()))
	if err != nil {
		return nil, errOrdinaryHostGrant
	}
	defer d.Close()
	h, err := ordinaryHostInstallation()
	if err != nil {
		return nil, errOrdinaryHostGrant
	}
	defer h.Close()
	record, err := readOrdinaryHostGrant(d, h, path, 0)
	if err != nil || record == nil || record.Directory.UID == 0 || record.Directory.UID != uint32(os.Geteuid()) {
		return nil, errOrdinaryHostGrant
	}
	return record, nil
}

func (g *ordinaryHostGrant) parseProfile(raw []byte, reserved []int) (ordinaryTCPProfile, error) {
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != g.ProfileSHA {
		return ordinaryTCPProfile{}, errOrdinaryHostGrant
	}
	p, err := parseOrdinaryTCPProfile(raw, reserved)
	if err != nil || p.Version != 2 {
		return ordinaryTCPProfile{}, errOrdinaryHostGrant
	}
	return p, nil
}

func ordinaryHostPrivateDirectory(path string, uid uint32) (*os.Root, error) {
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		return nil, errOrdinaryHostGrant
	}
	for name := path; ; name = filepath.Dir(name) {
		info, err := os.Lstat(name)
		id, ok := ordinaryHostIdentity(info)
		if err != nil || !ok || (id.UID != 0 && id.UID != uid) ||
			(info.Mode().Perm()&0022 != 0 && (id.UID != 0 || info.Mode()&os.ModeSticky == 0)) ||
			(name == path && (id.UID != uid || info.Mode().Perm() != 0700)) {
			return nil, errOrdinaryHostGrant
		}
		if name == "/" {
			break
		}
	}
	return os.OpenRoot(path)
}

func publishOrdinaryHostRecord(root *os.Root, name string, uid, gid int, mode os.FileMode, body []byte) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	id, err := ordinaryTCPRevision()
	if err != nil {
		return err
	}
	tmp := ".frp-ordinary-host-" + id
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	defer f.Close()
	n, err := f.Write(body)
	if err != nil || n != len(body) || f.Chown(uid, gid) != nil || f.Chmod(mode) != nil || f.Sync() != nil || f.Close() != nil {
		return errOrdinaryHostGrantPublish
	}
	// Publish without replacing any existing approval or deployment record.
	if err := root.Link(tmp, name); err != nil || root.Remove(tmp) != nil || dir.Sync() != nil {
		return errOrdinaryHostGrantPublish
	}
	return nil
}

func runOrdinaryHostApprove(args []string, out io.Writer) error {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return errOrdinaryHostGrant
	}
	f := flag.NewFlagSet(ordinaryHostApproveCommand, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	data := f.String("data", "", "")
	profile := f.String("profile", "", "")
	pin := f.String("profile-sha256", "", "")
	binaryPin := f.String("client-sha256", "", "")
	port := f.Int("management-port", 0, "")
	if f.Parse(args) != nil || f.NArg() != 0 ||
		f.NFlag() != 5 ||
		!exactOrdinaryHostPath(*data) || !exactOrdinaryHostPath(*profile) ||
		!frpLocalDigest.MatchString(*pin) || !frpLocalDigest.MatchString(*binaryPin) ||
		*port < 1024 || *port > 65535 {
		return errOrdinaryHostGrant
	}
	info, err := os.Lstat(*data)
	identity, ok := ordinaryHostIdentity(info)
	if err != nil || !ok || identity.UID == 0 {
		return errOrdinaryHostGrant
	}
	d, err := ordinaryHostPrivateDirectory(*data, identity.UID)
	if err != nil {
		return errOrdinaryHostGrant
	}
	defer d.Close()
	actual, err := d.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		return errOrdinaryHostGrant
	}
	// Require an existing real native installation, and exclude its active
	// gateway using the same existing state.json lock. Never create it as root.
	lock, err := d.OpenFile("state.json.lock", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return errOrdinaryHostGrant
	}
	defer lock.Close()
	li, err := lock.Stat()
	if err != nil || !li.Mode().IsRegular() || li.Mode().Perm() != 0600 {
		return errOrdinaryHostGrant
	}
	meta, ok := li.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != identity.UID || meta.Nlink != 1 ||
		unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errOrdinaryHostGrant
	}
	namedLock, err := d.Lstat("state.json.lock")
	if err != nil || !os.SameFile(li, namedLock) {
		return errOrdinaryHostGrant
	}
	h, err := ordinaryHostInstallation()
	if err != nil {
		return errOrdinaryHostGrant
	}
	defer h.Close()
	if managedFRPPackageDigest(managedFRPVisitorBinary) != *binaryPin ||
		!trustedFRPVisitorBinary(managedFRPVisitorBinary, *binaryPin) {
		return errOrdinaryHostGrant
	}
	source, err := ordinaryHostPrivateDirectory(filepath.Dir(*profile), identity.UID)
	if err != nil {
		return errOrdinaryHostGrant
	}
	defer source.Close()
	raw, err := readOrdinaryHostFile(source, filepath.Base(*profile), identity.UID, 0600, ordinaryHostGrantMax)
	if err != nil || len(raw) == 0 {
		return errOrdinaryHostGrant
	}
	defer clear(raw)
	g := ordinaryHostGrant{Version: 1, Data: *data, Directory: identity, ManagementPort: *port,
		Profile: *profile, ProfileSHA: *pin, BinarySHA: *binaryPin}
	approved, err := g.parseProfile(raw, []int{*port})
	if err != nil {
		return err
	}
	type materialEvidence struct {
		path  string
		root  *os.Root
		proof *core.FRPOrdinaryMaterialMetadata
	}
	evidence := make([]materialEvidence, 0, len(approved.Services))
	defer func() {
		for _, material := range evidence {
			material.proof.Close()
			_ = material.root.Close()
		}
	}()
	for _, svc := range approved.Services {
		dir, err := ordinaryHostPrivateDirectory(svc.Credentials, identity.UID)
		if err != nil {
			return errOrdinaryHostGrant
		}
		proof, err := core.HoldFRPOrdinaryMaterialMetadata(dir, uint64(identity.UID))
		if err != nil {
			_ = dir.Close()
			return errOrdinaryHostGrant
		}
		evidence = append(evidence, materialEvidence{svc.Credentials, dir, proof})
	}
	currentMaterial := func() bool {
		for _, material := range evidence {
			live, err := ordinaryHostPrivateDirectory(material.path, identity.UID)
			if err != nil {
				return false
			}
			left, lerr := live.Stat(".")
			right, rerr := material.root.Stat(".")
			_ = live.Close()
			if lerr != nil || rerr != nil || !os.SameFile(left, right) || !material.proof.Current() {
				return false
			}
		}
		return true
	}
	if found, err := readOrdinaryHostGrant(d, h, *data, 0); err != nil || found != nil {
		return errOrdinaryHostGrant
	}
	record, err := json.Marshal(g)
	if err != nil {
		return errOrdinaryHostGrant
	}
	sum := sha256.Sum256(record)
	// A partial publication intentionally fails closed. Never overwrite,
	// repair or retry blindly; no worker starts from either file alone.
	if !currentMaterial() {
		return errOrdinaryHostGrant
	}
	if err := publishOrdinaryHostRecord(h, ordinaryHostGrantKey(*data), 0, 0, 0444, []byte(hex.EncodeToString(sum[:])+"\n")); err != nil {
		return errOrdinaryHostGrantPublish
	}
	if !currentMaterial() {
		return errOrdinaryHostGrantPublish
	}
	if err := publishOrdinaryHostRecord(d, ordinaryHostGrantRecord, int(identity.UID), int(identity.GID), 0600, record); err != nil {
		return errOrdinaryHostGrantPublish
	}
	read, err := readOrdinaryHostGrant(d, h, *data, 0)
	current, currentErr := os.Lstat(*data)
	if err != nil || read == nil || *read != g || currentErr != nil || !os.SameFile(info, current) || !currentMaterial() {
		return errOrdinaryHostGrantPublish
	}
	_, err = fmt.Fprintln(out, `{"status":"approved_stopped"}`)
	return err
}

func (g *ordinaryHostGrant) validateListen(addr string) bool {
	// The usual native localhost HTTPS admission is also required in main.
	_, port, err := net.SplitHostPort(addr)
	return err == nil && port == strconv.Itoa(g.ManagementPort)
}

func (g *ordinaryHostGrant) preflight(reserved []int) error {
	raw, err := core.ReadFormalContainerProfileInput(g.Profile)
	if err != nil {
		return errOrdinaryHostGrant
	}
	defer clear(raw)
	ports := append([]int{g.ManagementPort}, reserved...)
	if _, err := g.parseProfile(raw, ports); err != nil {
		return err
	}
	if managedFRPPackageDigest(managedFRPVisitorBinary) != g.BinarySHA ||
		!trustedFRPVisitorBinary(managedFRPVisitorBinary, g.BinarySHA) {
		return errOrdinaryHostGrant
	}
	return nil
}

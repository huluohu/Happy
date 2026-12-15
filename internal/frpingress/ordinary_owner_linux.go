//go:build linux && (happy_managed_stcp_owner || !happy_managed_stcp_helper)

package frpingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ManagedSTCPOwner allows one retirement. Once the original helper has
// exited cleanly with that exact receipt, one new login can separately
// approve a resume-only successor. No paths or roster come from HTTP.
type ManagedSTCPOwner struct {
	mu                         sync.Mutex
	ctx                        context.Context
	approval                   OwnerManagedFRPApproval
	profile                    ordinaryProfile
	target, other              string
	targetID                   ordinaryService
	port                       int
	version                    uint64
	request                    [32]byte
	challenge, action, session string
	reviewedState              string
	resumePin                  string
	reviewSession              string
	launchAuthVersion          uint64
	reapedAt                   time.Time
	expires                    time.Time
	run                        *OwnerManagedFRPRun
	cancel                     context.CancelFunc
	closed, used               bool
	confirmed                  *managedDrainReceipt
}

// Only a complete helper response can create this process-local witness.
// Never reconstruct it from a surviving ledger or expose private run IDs.
type managedDrainReceipt struct {
	run     *OwnerManagedFRPRun
	session string
	request [32]byte
	result  ManagedSTCPResult
}

type ManagedSTCPResult struct {
	Status       string             `json:"status"`
	Preview      string             `json:"preview,omitempty"`
	Service      string             `json:"service,omitempty"`
	OtherService string             `json:"otherService,omitempty"`
	Digest       string             `json:"digest,omitempty"`
	Version      uint64             `json:"version,omitempty"`
	Port         int                `json:"port,omitempty"`
	Receipt      *ManagedSTCPResult `json:"receipt,omitempty"`
}

func OpenManagedSTCPOwner(ctx context.Context, directory, digest string) (*ManagedSTCPOwner, error) {
	bad := ErrRetirementUnavailable
	if ctx == nil || ctx.Err() != nil || len(digest) != 64 {
		return nil, bad
	}
	exe, e := os.Executable()
	if e != nil {
		return nil, bad
	}
	open := func(path string, flags int) (*os.File, error) {
		fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|flags, 0)
		if e != nil {
			return nil, bad
		}
		return os.NewFile(uintptr(fd), path), nil
	}
	dir, e := open(directory, unix.O_DIRECTORY)
	if e != nil {
		return nil, bad
	}
	m := &ManagedSTCPOwner{ctx: ctx}
	m.approval.Policy = dir
	success := false
	defer func() {
		if !success {
			m.Close()
		}
	}()
	root, e := managedHelperRoot(int(dir.Fd()))
	if e != nil {
		return nil, bad
	}
	defer root.Close()
	raw, e := readManagedOwnerApproval(dir)
	m.approval.Bootstrap = raw
	sum := sha256.Sum256(raw)
	if e != nil || hex.EncodeToString(sum[:]) != digest {
		return nil, bad
	}
	m.approval.Digest = sum
	b, e := parseManagedHelperBoot(bytes.NewReader(raw))
	defer clear(b.Key)
	if e != nil || len(b.Routes) != 2 {
		return nil, bad
	}
	manifest := ordinaryHelperManifest{}
	m.profile = ordinaryProfile{owner: b.Owner, manifest: b.Manifest, helper: b.Helper}
	for _, r := range b.Routes {
		manifest.frpNames = append(manifest.frpNames, r.Name)
		manifest.routes = append(manifest.routes, ordinaryAuthorityRoute{r.Route, ordinaryService(r.Service), r.Leaf})
		m.profile.services = append(m.profile.services, ordinaryService(r.Service))
		if r.Service == b.Retire.Service {
			m.target = r.Name
			m.targetID = ordinaryService(r.Service)
		} else {
			m.other = r.Name
		}
	}
	seal, e := manifest.seal()
	if e != nil || seal != b.Manifest || m.target == "" || m.other == "" {
		return nil, bad
	}
	m.port, m.version, m.request = b.Port, b.Retire.Version, b.Retire.Request
	m.approval.Helper, e = open(filepath.Join(filepath.Dir(exe), "happy-frp-managed-helper"), 0)
	if e != nil {
		return nil, bad
	}
	helper, e := copyApprovedFRPExecutable(m.approval.Helper, b.Helper)
	if e != nil {
		return nil, bad
	}
	helper.Close()
	success = true
	return m, nil
}

func readManagedOwnerApproval(dir *os.File) ([]byte, error) {
	bad := ErrRetirementUnavailable
	fd, e := unix.Openat(int(dir.Fd()), "approved.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, bad
	}
	f := os.NewFile(uintptr(fd), "approved.json")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return nil, bad
	}
	raw, e := io.ReadAll(io.LimitReader(f, managedHelperInputLimit+1))
	return raw, e
}

// OpenManagedSTCPResume additionally requires an independent pin of the
// original post-retirement ledger. No value is learned from the restore.
func OpenManagedSTCPResume(ctx context.Context, directory, digest, ledger string) (*ManagedSTCPOwner, error) {
	m, e := OpenManagedSTCPOwner(ctx, directory, digest)
	if e != nil {
		return nil, e
	}
	if !m.pinColdResume(ledger) {
		m.Close()
		return nil, ErrRetirementUnavailable
	}
	return m, nil
}

// Called only before the owner can be published to the management router.
func (m *ManagedSTCPOwner) pinColdResume(pin string) bool {
	if len(pin) != 64 || m.resumePin != "" || m.version != 1 || m.run != nil || len(m.profile.services) != 2 {
		return false
	}
	m.resumePin = pin
	return m.viewLocked("", 0, nil).Status == "resume"
}

// readOrdinary requires canonical bytes. At version two, exactly one
// target and its original request uniquely determine all retirement entries.
// The child repeats mode.accepts under the actual ledger lock.
func (m *ManagedSTCPOwner) pinnedRecord(r ordinaryRecord) bool {
	if m.resumePin == "" {
		return true
	}
	raw, e := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return e == nil && r.Version == 2 && hex.EncodeToString(sum[:]) == m.resumePin
}

func (m *ManagedSTCPOwner) pinnedPolicyCurrent() bool {
	held, e := m.approval.Policy.Stat()
	if e != nil {
		return false
	}
	current, e := os.Lstat(m.approval.Policy.Name())
	if e != nil || !os.SameFile(held, current) {
		return false
	}
	raw, e := readManagedOwnerApproval(m.approval.Policy)
	defer clear(raw)
	return e == nil && bytes.Equal(raw, m.approval.Bootstrap)
}

func (m *ManagedSTCPOwner) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	if m.cancel != nil {
		m.cancel()
	}
	if m.run != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = m.run.Stop(ctx)
	}
	clear(m.approval.Bootstrap)
	if m.approval.Policy != nil {
		m.approval.Policy.Close()
	}
	if m.approval.Helper != nil {
		m.approval.Helper.Close()
	}
}

func (m *ManagedSTCPOwner) Control(ctx context.Context, actor, epoch, session, action, preview string, confirm bool, live func() bool) ManagedSTCPResult {
	return m.ControlLogin(ctx, actor, epoch, session, action, preview, confirm, live, 0, nil)
}

// ControlLogin receives a server-side login-age check, never a browser timestamp.
func (m *ManagedSTCPOwner) ControlLogin(ctx context.Context, actor, epoch, session, action, preview string, confirm bool, live func() bool, authVersion uint64, fresh func(time.Time) bool) ManagedSTCPResult {
	bad := ManagedSTCPResult{Status: "refused"}
	if actor == "" || epoch == "" || session == "" || live == nil || ctx == nil {
		return bad
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.authorized(ctx, actor, epoch, session, live) {
		return bad
	}
	v := m.viewLocked(session, authVersion, fresh)
	allowed := (action == "enroll" && v.Status == "new") || (action == "start" && (v.Status == "enrolled" || v.Status == "resume")) || (action == "retire" && v.Status == "bound")
	// Consume a matching resume confirmation even if a restore made the
	// old v1 ledger startable again. Restoring v2 later must not revive it.
	if confirm && preview != "" && preview == m.challenge && m.reviewSession == session && m.action == action && m.reviewedState == "resume" && v.Status != "resume" {
		m.challenge = ""
		return bad
	}
	if !allowed {
		return bad
	}
	if !confirm {
		if preview != "" {
			return bad
		}
		// Issuing a new preview invalidates the previous HTTP approval even
		// when the helper no longer sees a live, joined sibling.
		m.challenge = ""
		expiry := time.Now().Add(time.Minute)
		if action == "retire" && (m.run.previewRetirement(ctx, m.request) != nil || !live() || ctx.Err() != nil) {
			return bad
		}
		m.reviewedState = v.Status
		m.reviewSession, m.action, m.challenge, m.expires = session, action, rand.Text(), expiry
		v.Status, v.Preview = "preview", m.challenge
		return v
	}
	if m.reviewedState != v.Status || preview == "" || m.challenge != preview || m.reviewSession != session || m.action != action || !time.Now().Before(m.expires) {
		return bad
	}
	m.challenge = ""
	if !live() || ctx.Err() != nil {
		return bad
	}
	switch action {
	case "enroll":
		if m.version != 1 {
			return bad
		}
		root, e := managedHelperRoot(int(m.approval.Policy.Fd()))
		if e != nil {
			return bad
		}
		defer root.Close()
		if initOrdinary(root, m.profile) != nil {
			return bad
		}
		v.Status = "enrolled"
		return v
	case "start":
		root, e := managedHelperRoot(int(m.approval.Policy.Fd()))
		if e != nil {
			return bad
		}
		defer root.Close()
		binding, e := m.profile.binding()
		if e != nil {
			return bad
		}
		record, e := readOrdinary(root, binding, len(m.profile.services))
		mode := reviewedStartMode(m.reviewedState)
		if e != nil || !mode.accepts(m.profile, record, m.targetID, m.request, m.version) || !m.pinnedRecord(record) || !ordinaryPendingAbsent(root) {
			return bad
		}
		approval := m.approval
		if m.run != nil && (mode != startResume || fresh == nil || !fresh(m.reapedAt)) {
			return bad
		}
		if mode == startResume {
			// On a cold resume too, the startup descriptors may now point
			// at a detached approval. Reopen the directory, reviewed bytes
			// and pinned sibling executable before handing them to the child.
			next, err := OpenManagedSTCPOwner(m.ctx, m.approval.Policy.Name(), v.Digest)
			if err != nil {
				return bad
			}
			defer next.Close()
			previous, err1 := m.approval.Policy.Stat()
			current, err2 := next.approval.Policy.Stat()
			if err1 != nil || err2 != nil || !os.SameFile(previous, current) || !bytes.Equal(next.approval.Bootstrap, m.approval.Bootstrap) || ctx.Err() != nil || !time.Now().Before(m.expires) || (m.run != nil && !fresh(m.reapedAt)) {
				return bad
			}
			approval = next.approval
		}
		life, cancel := context.WithCancel(m.ctx)
		approval.mode = mode
		run, e := StartReviewedOwnerManagedFRP(life, live, approval)
		if e != nil {
			cancel()
			return bad
		}
		m.run, m.cancel, m.used = run, cancel, mode == startResume
		m.session, m.confirmed, m.reapedAt, m.launchAuthVersion = session, nil, time.Time{}, authVersion
		if mode == startEnrolled {
			go func() {
				<-run.done
				ended := time.Now()
				m.mu.Lock()
				defer m.mu.Unlock()
				if m.run == run && !m.closed && run.waitErr == nil {
					m.reapedAt = ended
				}
			}()
		}
		go func() {
			defer cancel()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-life.Done():
					return
				case <-run.done:
					return
				case <-ticker.C:
					if !live() {
						return
					}
				}
			}
		}()
		v.Status = "bound"
		return v
	case "retire":
		m.used = true
		if m.run.ConfirmRetirement(ctx, m.request, true) != nil || !live() {
			return ManagedSTCPResult{Status: "unconfirmed"}
		}
		v.Status, v.Version = "retired", m.version+1
		m.confirmed = &managedDrainReceipt{m.run, session, m.request, v}
		return v
	}
	return bad
}

// View is side-effect free. It cannot create a ledger or start a process.
// A surviving ledger reports only persistence, never live stream closure.
func (m *ManagedSTCPOwner) View(ctx context.Context, actor, epoch, session string, live func() bool) ManagedSTCPResult {
	return m.ViewLogin(ctx, actor, epoch, session, live, 0, nil)
}

// ViewLogin receives a server-side login-age check, never a browser timestamp.
func (m *ManagedSTCPOwner) ViewLogin(ctx context.Context, actor, epoch, session string, live func() bool, authVersion uint64, fresh func(time.Time) bool) ManagedSTCPResult {
	bad := ManagedSTCPResult{Status: "refused"}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.authorized(ctx, actor, epoch, session, live) {
		return bad
	}
	return m.viewLocked(session, authVersion, fresh)
}
func (m *ManagedSTCPOwner) viewLocked(session string, authVersion uint64, fresh func(time.Time) bool) (result ManagedSTCPResult) {
	bad := ManagedSTCPResult{Status: "refused"}
	if m.resumePin != "" {
		// A changed read also invalidates any unconsumed review. Seeing
		// the old bytes again must never revive a previous challenge.
		defer func() {
			if result.Status == "refused" {
				m.challenge = ""
			}
		}()
		if !m.pinnedPolicyCurrent() {
			return bad
		}
	}
	// Scope is fixed by the reviewed bootstrap, never inferred from live
	// proxy names. It does not attest to either service's reachability.
	v := ManagedSTCPResult{
		Service: m.target, OtherService: m.other, Port: m.port, Version: m.version,
		Digest: hex.EncodeToString(m.approval.Digest[:]),
	}
	recovering := m.run != nil && m.session != session
	if m.run != nil {
		select {
		case <-m.run.done:
			if !recovering {
				v.Status = "stopped"
				return v
			}
			if authVersion == 0 || authVersion != m.launchAuthVersion || !m.used || m.version != 1 || m.run.waitErr != nil || m.reapedAt.IsZero() || fresh == nil || !fresh(m.reapedAt) {
				return bad
			}
		default:
			if recovering {
				return bad
			}
		}
		if !m.used {
			v.Status = "bound"
			m.run.mu.Lock()
			if m.run.used {
				// A preview exchange failed before any retirement request.
				// The listener still runs but its action pipe is unavailable.
				v.Status = "unconfirmed"
			}
			m.run.mu.Unlock()
			return v
		}
	}
	root, e := managedHelperRoot(int(m.approval.Policy.Fd()))
	if e != nil {
		return bad
	}
	defer root.Close()
	if !ordinaryPendingAbsent(root) {
		return bad
	}
	if m.resumePin != "" {
		// Verify the empty lock's metadata without acquiring it from a live helper.
		lock, e := checkedRetirementFile(root, ordinaryLock, os.O_RDONLY)
		if e != nil {
			return bad
		}
		st, e := lock.Stat()
		if err := lock.Close(); err != nil || e != nil || st.Size() != 0 {
			return bad
		}
	}
	_, a := root.Lstat(ordinaryLock)
	_, b := root.Lstat(ordinaryFile)
	if os.IsNotExist(a) && os.IsNotExist(b) && m.version == 1 && m.run == nil && m.resumePin == "" {
		v.Status = "new"
		return v
	}
	if a != nil || b != nil {
		return bad
	}
	pin, e := m.profile.binding()
	if e != nil {
		return bad
	}
	record, e := readOrdinary(root, pin, len(m.profile.services))
	if e != nil {
		return bad
	}
	used, ok := approvedStartRecord(m.profile, record, m.targetID, m.request, m.version)
	if !ok || !m.pinnedRecord(record) || (m.resumePin != "" && !used) {
		return bad
	}
	if recovering {
		// A persisted version alone is not an in-process handoff witness.
		exact := v
		exact.Status, exact.Version = "retired", record.Version
		c := m.confirmed
		if !used || c == nil || c.run != m.run || c.session != m.session || c.request != m.request || c.result != exact ||
			m.run.request != m.request || m.run.service != m.targetID || m.run.version != m.version || m.run.scope.owner != m.profile.owner {
			return bad
		}
		v.Status, v.Version = "resume", record.Version
		return v
	}
	if m.run == nil {
		v.Status = "enrolled"
		if used {
			v.Status = "resume"
			v.Version = record.Version
		}
	} else if used {
		v.Status = "recorded"
		v.Version = record.Version
		// Re-read the matching request and revision above first. The nested
		// receipt is historical, not a new assertion of sibling liveness.
		if c := m.confirmed; c != nil && c.run == m.run && c.session == session &&
			c.request == m.request && m.run.request == m.request &&
			m.run.service == m.targetID && m.run.version == m.version {
			exact := v
			exact.Status = "retired"
			if exact == c.result {
				v.Receipt = &exact
			}
		}
	} else {
		v.Status = "unconfirmed"
	}
	return v
}

func (m *ManagedSTCPOwner) authorized(ctx context.Context, actor, epoch, session string, live func() bool) bool {
	return actor != "" && epoch != "" && session != "" && ctx != nil && live != nil && !m.closed && m.ctx.Err() == nil && ctx.Err() == nil && live() &&
		m.profile.owner == sha256.Sum256([]byte("happy:frp:owner:v1\x00"+actor+"\x00"+epoch))
}

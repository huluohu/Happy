//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// OwnerManagedFRPApproval is assembled from a review inside Happy, not from
// a browser or FRP message. The reviewed bytes contain the single future
// action; starting passes the plan but does not confirm that action.
type OwnerManagedFRPApproval struct {
	Bootstrap      []byte
	Digest         [32]byte
	Helper, Policy *os.File
	mode           managedStartMode
}

type OwnerManagedFRPRun struct {
	owner   context.Context
	live    func() bool
	scope   ordinaryScope
	service ordinaryService
	version uint64
	request [32]byte
	in, out *os.File
	process *os.Process
	done    chan struct{}
	mu      sync.Mutex
	used    bool
	waitErr error

	previewSequence uint64
	previewExpiry   time.Time
}

// copyApprovedFRPExecutable stages exact executable bytes in a private
// sealed fd. The executed identity cannot diverge from the reviewed hash by
// swapping a path between verification and Start.
func copyApprovedFRPExecutable(source *os.File, expected [32]byte) (*os.File, error) {
	if source == nil || expected == ([32]byte{}) {
		return nil, ErrRetirementUnavailable
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 96<<20 || info.Mode().Perm()&022 != 0 {
		return nil, ErrRetirementUnavailable
	}
	fd, err := unix.MemfdCreate("happy-reviewed-frp-helper", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "happy-reviewed-frp-helper")
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.NewSectionReader(source, 0, info.Size()))
	if err != nil || n != info.Size() || !bytes.Equal(h.Sum(nil), expected[:]) || f.Chmod(0500) != nil {
		return nil, ErrRetirementUnavailable
	}
	if _, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil {
		return nil, err
	}
	keep = true
	return f, nil
}

func managedOwnerCommand(bootRead, actionRead, receiptWrite, policy, helper *os.File) *exec.Cmd {
	const executive = "/proc/self/fd/7"
	cmd := exec.Command(executive, "serve-inherited-owner-v3")
	cmd.Env = []string{"LANG=C"}
	cmd.ExtraFiles = []*os.File{bootRead, actionRead, receiptWrite, policy, helper}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

// StartReviewedOwnerManagedFRP is an opt-in parent entry. The parent already
// checked the exact owner and retained its lifetime; this checks it again at
// launch. A successful result means loopback bound, not proxy available.
func StartReviewedOwnerManagedFRP(owner context.Context, live func() bool, approved OwnerManagedFRPApproval) (*OwnerManagedFRPRun, error) {
	if !approved.mode.valid() || owner == nil || owner.Err() != nil || live == nil || !live() || approved.Policy == nil || len(approved.Bootstrap) > managedHelperInputLimit {
		return nil, ErrRetirementUnavailable
	}
	raw := bytes.Clone(approved.Bootstrap)
	defer clear(raw)
	if sha256.Sum256(raw) != approved.Digest {
		return nil, ErrRetirementUnavailable
	}
	b, err := parseManagedHelperBoot(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer clear(b.Key)
	var st unix.Stat_t
	if unix.Fstat(int(approved.Policy.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrRetirementUnavailable
	}
	helper, err := copyApprovedFRPExecutable(approved.Helper, b.Helper)
	if err != nil {
		return nil, err
	}
	defer helper.Close()
	bootRead, bootWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer bootRead.Close()
	defer bootWrite.Close()
	actionRead, actionWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer actionRead.Close()
	receiptRead, receiptWrite, err := os.Pipe()
	if err != nil {
		actionWrite.Close()
		return nil, err
	}
	defer receiptWrite.Close()
	keep := false
	defer func() {
		if !keep {
			actionWrite.Close()
			receiptRead.Close()
		}
	}()
	cmd := managedOwnerCommand(bootRead, actionRead, receiptWrite, approved.Policy, helper)
	run := &OwnerManagedFRPRun{owner: owner, live: live,
		scope: ordinaryScope{owner: b.Owner, boot: b.Boot, uid: os.Geteuid()}, service: ordinaryService(b.Retire.Service), version: b.Retire.Version,
		request: b.Retire.Request, in: actionWrite, out: receiptRead, done: make(chan struct{})}
	start := make(chan error, 1)
	go func() {
		// Pdeathsig is bound to the OS thread; keep it through the single Wait.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(run.done)
		if owner.Err() != nil || !live() {
			start <- ErrRetirementUnavailable
			return
		}
		if err := cmd.Start(); err != nil {
			start <- err
			return
		}
		run.process = cmd.Process
		unlink := context.AfterFunc(owner, func() { _ = cmd.Process.Signal(syscall.SIGTERM) })
		defer unlink()
		start <- nil
		run.waitErr = cmd.Wait()
		_ = run.in.Close()
		_ = run.out.Close()
	}()
	if err := <-start; err != nil {
		return nil, err
	}
	_ = bootRead.Close()
	_ = actionRead.Close()
	_ = receiptWrite.Close()
	failed := true
	defer func() {
		if failed {
			_ = run.process.Kill()
			<-run.done
		}
	}()
	if owner.Err() != nil || !live() || bootWrite.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		return nil, ErrRetirementUnavailable
	}
	if err := writeManagedLaunch(bootWrite, approved.mode, raw); err != nil {
		return nil, ErrRetirementUnavailable
	}
	if err := bootWrite.Close(); err != nil {
		return nil, err
	}
	if receiptRead.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return nil, ErrRetirementUnavailable
	}
	var notice [32]byte
	if _, err = io.ReadFull(receiptRead, notice[:]); err != nil || notice != managedBoundNotice(run.scope, b, approved.mode) || owner.Err() != nil || !live() || receiptRead.SetReadDeadline(time.Time{}) != nil {
		return nil, ErrRetirementUnavailable
	}
	select {
	case <-run.done:
		return nil, ErrRetirementUnavailable
	default:
	}
	keep, failed = true, false
	return run, nil
}

// ConfirmRetirement sends the previously reviewed action exactly once.
// No PID, guessed service label, or group stop constitutes a result.
func (r *OwnerManagedFRPRun) ConfirmRetirement(ctx context.Context, request [32]byte, confirm bool) error {
	if r == nil || ctx == nil || !confirm || request != r.request || ctx.Err() != nil || r.owner.Err() != nil || !r.live() {
		return ErrRetirementUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.used || !time.Now().Before(r.previewExpiry) || ctx.Err() != nil || r.owner.Err() != nil || !r.live() {
		return ErrRetirementStale
	}
	select {
	case <-r.done:
		return ErrRetirementUnavailable
	default:
	}
	r.used = true
	defer r.in.Close()
	defer r.out.Close()
	operation, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	stop := context.AfterFunc(r.owner, cancel)
	defer stop()
	// The request owns the only write. Cancellation before dispatch must
	// still interrupt it; no second command can be sent on these pipes.
	wakeWrite := context.AfterFunc(operation, func() { _ = r.in.Close() })
	defer wakeWrite()
	deadline, _ := operation.Deadline()
	if r.in.SetWriteDeadline(deadline) != nil || r.out.SetReadDeadline(deadline) != nil {
		return ErrRetirementUnconfirmed
	}
	base := ordinaryPipeSeal(r.scope, r.service, r.version, r.request)
	seal := managedReviewFrame(base, r.previewSequence, managedConfirm)
	if !r.live() || r.owner.Err() != nil || operation.Err() != nil || !time.Now().Before(deadline) {
		return ErrRetirementUnconfirmed
	}
	if n, err := r.in.Write(seal[:]); err != nil || n != len(seal) || r.in.Close() != nil {
		return ErrRetirementUnconfirmed
	}
	// Full confirmation and EOF are irreversible. Losing only the HTTP
	// client now must not discard an exact receipt for the same owner's
	// later GET. Keep the original absolute deadline and owner lifetime.
	wakeRead := context.AfterFunc(r.owner, func() { _ = r.out.Close() })
	defer wakeRead()
	current := func() bool {
		return r.live() && r.owner.Err() == nil && time.Now().Before(deadline)
	}
	if !current() {
		return ErrRetirementUnconfirmed
	}
	want := ordinaryPipeReceipt(seal, r.version+1)
	raw, err := io.ReadAll(io.LimitReader(r.out, int64(len(want)+1)))
	if err != nil || !bytes.Equal(raw, want[:]) || !current() {
		return ErrRetirementUnconfirmed
	}
	return nil
}

func (r *OwnerManagedFRPRun) Stop(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrRetirementUnavailable
	}
	defer r.in.Close()
	defer r.out.Close()
	select {
	case <-r.done:
		return r.waitErr
	default:
	}
	err := r.process.Signal(syscall.SIGTERM)
	if err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-r.done:
		return r.waitErr
	case <-ctx.Done():
		_ = r.process.Kill()
		return fmt.Errorf("%w: helper stop not yet reaped", ErrRetirementUnconfirmed)
	}
}

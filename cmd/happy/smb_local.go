package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/smb"
	"happy.local/happy/internal/core"
)

const smbLocalCommand = "smb-local"

type smbLocalSnapshot struct {
	name string
	data []byte
}

func (*smbLocalSnapshot) Close() error                                { return nil }
func (*smbLocalSnapshot) Label() string                               { return "HAPPY" }
func (*smbLocalSnapshot) ReadLink(string) (string, error)             { return "", os.ErrPermission }
func (*smbLocalSnapshot) WriteFile(string, []byte, os.FileMode) error { return os.ErrPermission }
func (*smbLocalSnapshot) MkDir(string, os.FileMode) error             { return os.ErrPermission }
func (*smbLocalSnapshot) DeleteDir(string) error                      { return os.ErrPermission }
func (*smbLocalSnapshot) DeleteFile(string) error                     { return os.ErrPermission }
func (*smbLocalSnapshot) Rename(string, string) error                 { return os.ErrPermission }
func (f *smbLocalSnapshot) ReadFile(path string) ([]byte, error) {
	if path != "/"+f.name {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(f.data), nil
}
func (f *smbLocalSnapshot) ListDir(path string) ([]filesystem.DirEntry, error) {
	if path != "/" {
		return nil, os.ErrNotExist
	}
	return []filesystem.DirEntry{filesystem.NewDirEntry(2, f.name, 1)}, nil
}
func (f *smbLocalSnapshot) Stat(path string) (filesystem.Stat, error) {
	if path == "/" {
		return filesystem.NewStat(0o040500, 0, 1), nil
	}
	if path != "/"+f.name {
		return nil, os.ErrNotExist
	}
	return filesystem.NewStat(0o100400, uint64(len(f.data)), 2), nil
}

func runSMBLocal(ctx context.Context, args []string, out io.Writer) error {
	bad := errors.New("smb_local_usage")
	if len(args) < 3 || len(args) > 4 {
		return bad
	}
	values := map[string]string{}
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[key] != "" {
			return bad
		}
		switch key {
		case "--file", "--directory", "--credentials", "--port", "--scratch", "--scratch-store", "--workbench-review", "--expect-sha256", "--workbench-rename":
			values[key] = value
		default:
			return bad
		}
	}
	modes := 0
	for _, key := range []string{"--file", "--directory", "--scratch", "--scratch-store", "--workbench-review"} {
		if values[key] != "" {
			modes++
		}
	}
	if modes != 1 || values["--credentials"] == "" || values["--port"] == "" ||
		(len(args) == 4 && values["--expect-sha256"] == "" && values["--workbench-rename"] == "") {
		return bad
	}
	rename := values["--workbench-rename"] != ""
	if rename && (values["--workbench-rename"] != "on" || values["--scratch-store"] == "") {
		return bad
	}
	var expected *[sha256.Size]byte
	if digest := values["--expect-sha256"]; digest != "" {
		if values["--workbench-review"] == "" || len(digest) != sha256.Size*2 {
			return bad
		}
		raw, err := hex.DecodeString(digest)
		if err != nil {
			return bad
		}
		value := [sha256.Size]byte(raw)
		expected = &value
	}
	port, e := strconv.Atoi(values["--port"])
	if e != nil || port < 1024 || port > 65535 || strconv.Itoa(port) != values["--port"] {
		return bad
	}
	var f filesystem.Filesystem
	var user, password string
	if review := values["--workbench-review"]; review != "" {
		var err error
		user, password, err = core.ReadSMBLocalReader(values["--credentials"])
		if err != nil {
			return err
		}
		f, err = openSMBWorkbenchReview(review, expected)
		if err != nil {
			return err
		}
	} else if workbench := values["--scratch-store"]; workbench != "" {
		var err error
		user, password, err = core.ReadSMBLocalReader(values["--credentials"])
		if err != nil {
			return err
		}
		durable, err := openSMBWorkbench(workbench)
		if err != nil {
			return err
		}
		if rename {
			durable.allowWorkbenchRename()
		}
		f = durable
	} else if scratch := values["--scratch"]; scratch != "" {
		if scratch != "volatile" || values["--file"] != "" || values["--directory"] != "" {
			return bad
		}
		var err error
		user, password, err = core.ReadSMBLocalReader(values["--credentials"])
		if err != nil {
			return err
		}
		f = newSMBScratch()
	} else if file := values["--file"]; file != "" {
		name, data, u, p, err := core.ReadSMBLocalSnapshot(file, values["--credentials"])
		if err != nil {
			return err
		}
		f = &smbLocalSnapshot{name: name, data: data}
		user, password = u, p
	} else {
		rows, u, p, err := core.ReadSMBDirectorySnapshot(values["--directory"], values["--credentials"])
		if err != nil {
			return err
		}
		f = newSMBLocalDirectory(rows)
		user, password = u, p
	}
	defer f.Close()
	watch := newSMBCredentialWatch()
	watch.remember(values["--credentials"], user, password)
	if ctx == nil || !watch.current(ctx) {
		clear(watch.key[:])
		return errors.New("smb_local_input_unavailable")
	}
	managed, e := startLocalSMB(ctx, f, nil, nil, user, password, port)
	password = ""
	if e != nil {
		clear(watch.key[:])
		return e
	}
	defer managed.Close()
	go watch.run(ctx, managed)
	note := "SMB signed read-only share"
	if _, ok := f.(*smbWorkbenchReview); ok {
		note = "SMB signed read-only workbench review"
	}
	if scratch, ok := f.(*smbScratch); ok {
		note = "SMB signed volatile scratch share (writes disappear on stop)"
		if scratch.disk != nil {
			note = "SMB signed persistent workbench share"
		}
	}
	if rename {
		note += " (rename enabled, one client)"
	}
	if _, e = fmt.Fprintf(out, "%s listening on %s\n", note, managed.address); e != nil {
		return e
	}
	<-managed.done
	if managed.credentialsRevoked.Load() && ctx.Err() == nil {
		return errors.New("smb_local_credentials_revoked")
	}
	if managed.err != nil && ctx.Err() == nil {
		return errors.New("smb_local_server_stopped")
	}
	return nil
}

type localSMBRuntime struct {
	savedDedicatedLoopback     bool
	savedWritableWorkspace     bool
	dedicatedAccountTransports bool
	retireAfterPause           func(string) (smb.LocalAccountRetirementState, error)
	retireLocalAccount         func(string) (smb.LocalAccountRetirementState, error)
	observeRetirement          func(string) (smb.LocalAccountRetirementState, error)
	freezeAccountData          func(string) (smb.LocalDataFreezeState, error)
	observeDataFreeze          func(string) (smb.LocalDataFreezeState, error)
	address                    string
	encryptionRequired         bool
	additionalNames            []string
	writableWorkspace          string
	ready                      atomic.Bool
	credentialsRevoked         atomic.Bool
	accountCount               int // immutable once the managed runtime is exposed
	resources                  sync.Once
	release                    func()
	stopContext                func() bool
	done                       chan struct{}
	err                        error
}

func (r *localSMBRuntime) Close() {
	r.stopContext()
	r.shutdown()
	<-r.done
}
func (r *localSMBRuntime) shutdown() {
	r.ready.Store(false)
	r.resources.Do(r.release)
}
func (r *localSMBRuntime) Status() core.NativeSMBStatus {
	status := core.NativeSMBStatus{SavedDedicatedLoopback: r.savedDedicatedLoopback, SavedWritableWorkspace: r.savedWritableWorkspace, Enabled: true, Listening: r.ready.Load(), Address: r.address, Share: "happy", AdditionalShares: append([]string(nil), r.additionalNames...), WritableWorkspace: r.writableWorkspace, ReadOnly: true, SigningRequired: true, EncryptionRequired: r.encryptionRequired}
	status.DedicatedAccountTransports = status.Listening && r.dedicatedAccountTransports
	if !status.Listening && r.credentialsRevoked.Load() {
		select {
		case <-r.done:
			// Account impact is the admitted profile size, never a session
			// count or an identifier for the changed credential.
			status.RevocationAffectedAccounts = r.accountCount
		default:
		}
	}
	return status
}

type preparedNativeSMB struct {
	admission      core.NativeSMBAdmission
	defaultShare   *smbLocalDirectory
	defaultReaders []localSMBReader
	extraShares    []localSMBExtraShare
	user, password string
	watch          *smbCredentialWatch
	workspace      *localSMBWorkspace
	accountCount   int
}

func prepareManagedNativeSMB(ctx context.Context, p core.NativeSMBProfile) (*preparedNativeSMB, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("smb_local_input_unavailable")
	}
	members, user, password, e := core.ReadSMBDirectorySnapshot(p.Directory, p.CredentialFile)
	if e != nil {
		return nil, e
	}
	watch := newSMBCredentialWatch()
	watch.remember(p.CredentialFile, user, password)
	if len(p.AdditionalShares) > 3 {
		return nil, errors.New("smb_local_share_unavailable")
	}
	extras := make([]localSMBExtraShare, 0, len(p.AdditionalShares))
	assigned := map[string]bool{user: true}
	admitReaders := func(files []string, limit int) ([]localSMBReader, error) {
		if len(files) > limit {
			return nil, errors.New("smb_local_share_unavailable")
		}
		readers := make([]localSMBReader, 0, len(files))
		for _, file := range files {
			if ctx.Err() != nil {
				return nil, errors.New("smb_local_share_unavailable")
			}
			name, credential, err := core.ReadSMBLocalReader(file)
			if err != nil || assigned[name] {
				return nil, errors.New("smb_local_share_unavailable")
			}
			watch.remember(file, name, credential)
			assigned[name] = true
			readers = append(readers, localSMBReader{user: name, password: credential})
		}
		return readers, nil
	}
	mainReaders, err := admitReaders(p.ReaderCredentialFiles, core.NativeSMBReaderLimit)
	if err != nil {
		return nil, err
	}
	for _, share := range p.AdditionalShares {
		if ctx.Err() != nil || !core.ValidNativeSMBAdditionalName(share.Name) {
			return nil, errors.New("smb_local_share_unavailable")
		}
		custody := share.CredentialFile
		separate := custody != ""
		if !separate {
			custody = p.CredentialFile
		}
		rows, reader, secret, err := core.ReadSMBDirectorySnapshot(share.Directory, custody)
		if err != nil || separate && assigned[reader] || !separate && (reader != user || secret != password) {
			return nil, errors.New("smb_local_share_unavailable")
		}
		watch.remember(custody, reader, secret)
		assigned[reader] = true
		additionalReaders, err := admitReaders(share.ReaderCredentialFiles, core.NativeSMBReaderLimit)
		if err != nil {
			return nil, err
		}
		extras = append(extras, localSMBExtraShare{name: share.Name, user: reader, password: secret,
			fs: newSMBLocalDirectory(rows), additionalReaders: additionalReaders})
	}
	if !watch.current(ctx) {
		return nil, errors.New("smb_local_input_unavailable")
	}
	var workspace *localSMBWorkspace
	if configured := p.PersistentWorkspace; configured != nil {
		if !configured.AdmitsTransport(p.PrivateLAN) || !core.ValidNativeSMBAdditionalName(configured.Name) ||
			len(configured.ReaderCredentialFiles) < 1 {
			return nil, errors.New("smb_local_share_unavailable")
		}
		writers, err := admitReaders(append([]string{configured.WriterCredentialFile}, configured.AdditionalWriterCredentialFiles...), 3)
		if err != nil {
			return nil, err
		}
		readers, err := admitReaders(configured.ReaderCredentialFiles, core.NativeSMBReaderLimit)
		if err != nil {
			return nil, err
		}
		var store filesystem.Filesystem
		switch configured.Backend {
		case "":
			if len(writers) != 1 {
				return nil, errors.New("smb_local_share_unavailable")
			}
			workbench, err := openSMBWorkbench(configured.Directory)
			if err != nil {
				return nil, err
			}
			workbench.allowWorkbenchRename()
			store = workbench
		case "directory":
			var err error
			store, err = openSMBManagedFolder(configured.Directory)
			if err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("smb_local_share_unavailable")
		}
		if !watch.current(ctx) {
			store.Close()
			return nil, errors.New("smb_local_input_unavailable")
		}
		workspace = &localSMBWorkspace{name: configured.Name, writers: writers, readers: readers, store: store, allowPrivateLAN: configured.PrivateLANWritable}
	}
	admission, ok := core.NewNativeSMBAdmission(p.Version, p.SuspendedAccounts, assigned)
	if !ok {
		clear(watch.key[:])
		workspace.close()
		return nil, errors.New("smb_local_share_unavailable")
	}
	return &preparedNativeSMB{admission: admission,
		defaultShare: newSMBLocalDirectory(members), defaultReaders: mainReaders, extraShares: extras,
		user: user, password: password, watch: watch, workspace: workspace, accountCount: admission.Count(),
	}, nil
}

func prepareApprovedNativeSMB(ctx context.Context, p core.NativeSMBProfile, startup *core.NativeSMBStartup) (*preparedNativeSMB, error) {
	defer startup.Close()
	if ctx == nil || ctx.Err() != nil || !startup.Current(p) {
		return nil, errors.New("smb_native_profile_invalid")
	}
	ready, err := prepareManagedNativeSMB(ctx, p)
	if err != nil {
		return nil, err
	}
	return finishApprovedNativeSMB(ctx, p, startup, ready)
}

func finishApprovedNativeSMB(ctx context.Context, p core.NativeSMBProfile, startup *core.NativeSMBStartup, ready *preparedNativeSMB) (*preparedNativeSMB, error) {
	if !ready.watch.current(ctx) || !startup.Current(p) || ctx.Err() != nil {
		clear(ready.watch.key[:])
		ready.workspace.close()
		return nil, errors.New("smb_native_profile_invalid")
	}
	return ready, nil
}

func startManagedNativeSMB(ctx context.Context, p core.NativeSMBProfile, startup *core.NativeSMBStartup) (*localSMBRuntime, error) {
	ready, err := prepareApprovedNativeSMB(ctx, p, startup)
	if err != nil {
		return nil, err
	}
	runtime, err := startProfileSMB(ctx, ready.defaultShare, ready.defaultReaders, ready.extraShares, ready.user, ready.password, p.Port, p.PrivateLAN, ready.workspace, &ready.admission, p.DedicatedAccountTransports)
	if err != nil {
		clear(ready.watch.key[:])
		ready.workspace.close()
		return nil, err
	}
	runtime.accountCount = ready.accountCount
	go ready.watch.run(ctx, runtime)
	return runtime, nil
}

type localSMBWorkspace struct {
	name            string
	writers         []localSMBReader
	readers         []localSMBReader
	store           filesystem.Filesystem
	allowPrivateLAN bool
}

func (w *localSMBWorkspace) close() {
	if w != nil {
		_ = w.store.Close()
	}
}

type localSMBReader struct {
	user, password string
}

type localSMBExtraShare struct {
	name, user, password string
	fs                   filesystem.Filesystem
	additionalReaders    []localSMBReader
}

// smbPrivateListener checks actual socket addresses before any SMB negotiation.
type smbPrivateListener struct {
	net.Listener
	local, peer netip.Addr
}

func (l *smbPrivateListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		local, localOK := conn.LocalAddr().(*net.TCPAddr)
		peer, peerOK := conn.RemoteAddr().(*net.TCPAddr)
		if localOK && peerOK && local.AddrPort().Addr().Unmap() == l.local &&
			peer.AddrPort().Addr().Unmap() == l.peer {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func startLocalSMB(ctx context.Context, f filesystem.Filesystem, readers []localSMBReader, extras []localSMBExtraShare, user, password string, port int) (*localSMBRuntime, error) {
	return startProfileSMB(ctx, f, readers, extras, user, password, port, nil, nil, nil, false)
}

// Standalone smb-local retains its explicit one-account startup. Native
// profiles filter credentials before registration, never by clearing ACLs.
func smbProfileRegistration(s *smb.Server, admission *core.NativeSMBAdmission) func(string, string) {
	if admission == nil {
		return s.AddUser
	}
	return func(name, secret string) { admission.Register(s.AddUser, name, secret) }
}

func startProfileSMB(ctx context.Context, f filesystem.Filesystem, readers []localSMBReader, extras []localSMBExtraShare, user, password string, port int, lan *core.NativeSMBPrivateLAN, workspace *localSMBWorkspace, admission *core.NativeSMBAdmission, dedicated bool) (*localSMBRuntime, error) {
	return startProfileSMBWithGate(ctx, f, readers, extras, user, password, port, lan, workspace, admission, dedicated, nil)
}

type smbSavedStartup interface {
	Port() int
	Current() bool
	Close()
	Snapshot(context.Context) (core.NativeSMBSavedSnapshot, error)
}

type smbLoopbackGate struct {
	refresh, current func() bool
}
type smbSavedListener struct {
	net.Listener
	gate *smbLoopbackGate
}

func (l *smbSavedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !l.gate.current() {
		c.Close()
		l.Listener.Close()
		return nil, net.ErrClosed
	}
	return c, nil
}

func startProfileSMBWithGate(ctx context.Context, f filesystem.Filesystem, readers []localSMBReader, extras []localSMBExtraShare, user, password string, port int, lan *core.NativeSMBPrivateLAN, workspace *localSMBWorkspace, admission *core.NativeSMBAdmission, dedicated bool, gate *smbLoopbackGate) (*localSMBRuntime, error) {
	if dedicated && admission == nil {
		return nil, errors.New("smb_native_profile_invalid")
	}
	if ctx == nil || ctx.Err() != nil || port < 1024 || port > 65535 {
		return nil, errors.New("smb_local_input_unavailable")
	}
	local, peer := netip.MustParseAddr("127.0.0.1"), netip.Addr{}
	if lan != nil {
		var valid bool
		local, peer, valid = lan.Endpoints()
		if _, snapshot := f.(*smbLocalDirectory); !valid || !snapshot || workspace != nil && !workspace.allowPrivateLAN {
			return nil, errors.New("smb_local_input_unavailable")
		}
		for _, share := range extras {
			if _, snapshot := share.fs.(*smbLocalDirectory); !snapshot {
				return nil, errors.New("smb_local_input_unavailable")
			}
		}
	}
	newServer := smb.New
	if dedicated {
		newServer = smb.NewDedicatedLocalServer
	}
	s := newServer()
	s.SetName("HAPPY")
	s.RequireSigning = true
	s.EncryptData = lan != nil || gate != nil && dedicated
	s.MaxConnections = 8
	s.MaxConnectionsPerSource = 8
	s.MaxPreAuthConnections = 4
	s.MaxPreAuthPerSource = 4
	s.PreAuthTimeout = 8 * time.Second
	s.RecordTimeout = 8 * time.Second
	s.IdleTimeout = 60 * time.Second
	s.MaxInFlight = 2
	s.MaxInFlightTotal = 8
	s.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	register := smbProfileRegistration(s, admission)
	register(user, password)
	password = ""
	shareName := "happy"
	allow := func(first string, additional []localSMBReader) []string {
		names := []string{first}
		for i := range additional {
			register(additional[i].user, additional[i].password)
			additional[i].password = ""
			names = append(names, additional[i].user)
		}
		return names
	}
	options := []smb.ShareOption{smb.AllowUsers(allow(user, readers)...), smb.ReadOnly()}
	if _, ok := f.(*smbWorkbenchReview); ok {
		if len(extras) != 0 {
			s.Close()
			return nil, errors.New("smb_local_share_unavailable")
		}
		shareName = "happy-workbench-review"
	}
	if scratch, ok := f.(*smbScratch); ok {
		if len(extras) != 0 {
			s.Close()
			return nil, errors.New("smb_local_share_unavailable")
		}
		shareName = "happy-scratch"
		if scratch.disk != nil {
			shareName = "happy-workbench"
		}
		if scratch.renameEnabled {
			// Serialize the path-changing operations, including CLOSE, across
			// the dedicated writable share. The default mode is unchanged.
			s.MaxConnections, s.MaxConnectionsPerSource = 1, 1
			s.MaxPreAuthConnections, s.MaxPreAuthPerSource = 1, 1
			s.MaxInFlight, s.MaxInFlightTotal = 1, 1
		}
		options = []smb.ShareOption{smb.AllowUsers(user)}
	}
	if s.Share(shareName, f, options...) != nil {
		s.Close()
		return nil, errors.New("smb_local_share_unavailable")
	}
	names := make([]string, 0, len(extras))
	for i := range extras {
		share := &extras[i]
		if share.user != user {
			register(share.user, share.password)
		}
		share.password = ""
		allowed := allow(share.user, share.additionalReaders)
		if s.Share(share.name, share.fs, smb.ReadOnly(), smb.AllowUsers(allowed...)) != nil {
			s.Close()
			return nil, errors.New("smb_local_share_unavailable")
		}
		names = append(names, share.name)
	}
	workspaceName := ""
	if workspace != nil {
		if _, ok := f.(*smbLocalDirectory); !ok || workspace.store == nil ||
			len(workspace.writers) == 0 || len(workspace.readers) == 0 ||
			!core.ValidNativeSMBAdditionalName(workspace.name) || workspace.allowPrivateLAN != (lan != nil) {
			s.Close()
			return nil, errors.New("smb_local_share_unavailable")
		}
		writerNames := make([]string, 0, len(workspace.writers))
		for idx := range workspace.writers {
			entry := &workspace.writers[idx]
			writerNames = append(writerNames, entry.user)
			register(entry.user, entry.password)
			entry.password = ""
		}
		allowed := append(append([]string(nil), writerNames...), allow(writerNames[0], workspace.readers)[1:]...)
		// Preserve durable ordering of writes/rename across writer and reviewer.
		// More than one signed connection is allowed, but only one in-flight operation.
		s.MaxInFlight, s.MaxInFlightTotal = 1, 1
		if s.Share(workspace.name, workspace.store,
			smb.AllowUsers(allowed...), smb.WriteUsers(writerNames...)) != nil {
			s.Close()
			return nil, errors.New("smb_local_share_unavailable")
		}
		workspaceName = workspace.name
	}
	address := net.JoinHostPort(local.String(), strconv.Itoa(port))
	if gate != nil && (lan != nil || !gate.refresh() || ctx.Err() != nil) {
		s.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	l, e := net.Listen("tcp4", address)
	if e != nil {
		s.Close()
		return nil, errors.New("smb_local_listen_failed")
	}
	if gate != nil {
		// Once the socket exists, never wait for filesystem I/O. The
		// pre-bind proof must still be fresh before admitting any client.
		if !gate.current() || ctx.Err() != nil {
			l.Close()
			s.Close()
			return nil, errors.New("smb_saved_start_unavailable")
		}
		l = &smbSavedListener{Listener: l, gate: gate}
	}
	if lan != nil {
		l = &smbPrivateListener{Listener: l, local: local, peer: peer}
	}
	r := &localSMBRuntime{dedicatedAccountTransports: dedicated, address: address, encryptionRequired: s.EncryptData, additionalNames: names, writableWorkspace: workspaceName, done: make(chan struct{}), release: func() { _ = l.Close(); _ = s.Close(); workspace.close() }}
	if dedicated {
		r.retireLocalAccount = s.RetireLocalAccount
		r.retireAfterPause = s.RetireFrozenDedicatedAccount
		r.observeRetirement = s.LocalAccountRetirementStatus
	} else {
		// The separate data freeze uses this same management controller.
		// Do not give it a hard-retirement callback for shared transports.
		deny := func(string) (smb.LocalAccountRetirementState, error) {
			return 0, smb.ErrLocalRetirementUnavailable
		}
		r.retireLocalAccount, r.observeRetirement = deny, deny
	}
	r.freezeAccountData = s.FreezeLocalAccountData
	r.observeDataFreeze = s.LocalAccountDataFreezeStatus
	r.ready.Store(true)
	r.stopContext = context.AfterFunc(ctx, r.shutdown)
	go func() {
		defer close(r.done)
		r.err = s.Serve(l)
		r.shutdown()
	}()
	return r, nil
}

package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/jsonbound"
)

var ErrDAVSyncJobStopped = errors.New("dav_sync_job_stopped")
var errDAVSyncJobInput = errors.New("dav_sync_job_input")
var errDAVSyncJobChanged = errors.New("dav_sync_job_changed")
var errDAVSyncJobJournal = errors.New("dav_sync_job_journal_uncertain")

const davSyncJournalName = "sync-state.json"

type davSyncJobProfile struct {
	Version         int                    `json:"version"`
	Scope           NativeDAVSyncSelection `json:"scope"`
	IntervalSeconds int                    `json:"intervalSeconds"`
}
type davSyncJobState struct {
	Version int                   `json:"version"`
	Job     string                `json:"job"`
	Phase   string                `json:"phase"`
	Next    time.Time             `json:"next"`
	Started time.Time             `json:"started"`
	Runs    uint64                `json:"runs"`
	Last    davsource.SyncReceipt `json:"last"`
}
type DAVSyncJobStatus struct {
	Digest          string                 `json:"approveJob"`
	JournalDigest   string                 `json:"journalDigest,omitempty"`
	Source          string                 `json:"source"`
	Destination     string                 `json:"destination"`
	Scope           NativeDAVSyncSelection `json:"scope"`
	IntervalSeconds int                    `json:"intervalSeconds"`
	State           *davSyncJobState       `json:"state,omitempty"`
}

func advanceDAVSyncJob(ctx context.Context, s davSyncJobState, now time.Time, interval time.Duration,
	persist func(davSyncJobState) error, run func(context.Context) (davsource.SyncReceipt, error), finish func() time.Time) (davSyncJobState, error) {
	if s.Phase != "ready" {
		return s, ErrDAVSyncJobStopped
	}
	if now.Before(s.Next) {
		return s, nil
	}
	if ctx.Err() != nil {
		return s, ctx.Err()
	}
	if s.Runs == ^uint64(0) {
		return s, errDAVSyncJobJournal
	}
	s.Runs++
	s.Phase = "attempting"
	s.Started = now
	// Persist and fsync before allowing even a read-only preview. An abruptly
	// stopped process must leave a clear no-auto-retry fence.
	if err := persist(s); err != nil {
		return s, err
	}
	report, err := run(ctx)
	s.Last = report
	if err == nil && report.State == "completed" {
		s.Phase = "ready"
		s.Next = now.Add(interval)
		if end := finish(); end.After(now) {
			s.Next = end.Add(interval)
		}
	} else {
		s.Phase = "blocked"
		if s.Last.State == "" || s.Last.State == "completed" {
			s.Last.State = "not_confirmed"
		}
	}
	return s, persist(s)
}

func davSyncJobDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func loadDAVSyncJobProfile(path string) (davSyncJobProfile, error) {
	var p davSyncJobProfile
	raw, err := readLocalPrivateInput(path, 8192)
	if err != nil {
		return p, errDAVSyncJobInput
	}
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || strictObject(raw, map[string]bool{"version": true, "scope": true, "intervalSeconds": true}, &p) != nil {
		return p, errDAVSyncJobInput
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || strictObject(fields["scope"], map[string]bool{"from": true, "to": true, "sourceFolder": true, "targetFolder": true, "bidirectional": true, "recursive": true}, &p.Scope) != nil ||
		p.Version != 1 || p.IntervalSeconds < 60 || p.IntervalSeconds > 86400 || p.Scope.From == "" || p.Scope.To == "" || p.Scope.From == p.Scope.To ||
		p.Scope.SourceFolder == nil || p.Scope.TargetFolder == nil {
		return p, errDAVSyncJobInput
	}
	return p, nil
}

func readDAVSyncJobState(root *os.Root) (*davSyncJobState, string, error) {
	raw, err := localRead(root, davSyncJournalName, 32768)
	if err != nil {
		return nil, "", errDAVSyncJobJournal
	}
	if raw == nil {
		return nil, "", nil
	}
	var s davSyncJobState
	if json.Unmarshal(raw, &s) != nil || s.Version != 1 || !autoHex(s.Job, 64) || s.Next.IsZero() {
		return nil, "", errDAVSyncJobJournal
	}
	switch s.Phase {
	case "ready", "attempting", "blocked", "paused":
	default:
		return nil, "", errDAVSyncJobJournal
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, "", errDAVSyncJobJournal
	}
	return &s, davSyncJobDigest(raw), nil
}
func writeDAVSyncJobState(root *os.Root, s davSyncJobState) error {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 32768 {
		return errDAVSyncJobJournal
	}
	temp := ".dav-sync-state-" + rand.Text()
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errDAVSyncJobJournal
	}
	defer root.Remove(temp)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !localPrivateFile(f, info) {
		return errDAVSyncJobJournal
	}
	if n, err := f.Write(raw); err != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return errDAVSyncJobJournal
	}
	if root.Rename(temp, davSyncJournalName) != nil {
		return errDAVSyncJobJournal
	}
	dir, err := root.Open(".")
	if err != nil {
		return errDAVSyncJobJournal
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errDAVSyncJobJournal
	}
	return nil
}

// NativeDAVSyncJob exposes the same reviewed authority to a foreground
// supervisor or a cron tick. It never installs a system service or alters
// a live Happy listener. The journal directory is exclusive to this job.
func NativeDAVSyncJob(ctx context.Context, action, data, port, profilePath, readerPath, writerPath, journalPath, approved string, out io.Writer) error {
	if runtime.GOOS != "linux" || ctx == nil || out == nil {
		return errDAVSyncJobInput
	}
	for _, p := range []string{data, profilePath, readerPath, writerPath, journalPath} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errDAVSyncJobInput
		}
	}
	for _, p := range []string{data, readerPath, writerPath, filepath.Dir(profilePath)} {
		separate := func(a, b string) bool {
			rel, err := filepath.Rel(a, b)
			return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
		}
		if !separate(p, journalPath) || !separate(journalPath, p) {
			return errDAVSyncJobInput
		}
	}
	profile, err := loadDAVSyncJobProfile(profilePath)
	if err != nil {
		return err
	}
	reg, err := OpenNativeDAVRegistry(data, port)
	if err != nil {
		return err
	}
	book, revision, err := reg.Catalog()
	if err != nil {
		return err
	}
	a, ok := book.Source(profile.Scope.From)
	b, found := book.Source(profile.Scope.To)
	if !ok || !found || davsource.ValidateNativeFolderPath(a.Collection, profile.Scope.SourceFolder) != nil ||
		davsource.ValidateNativeFolderPath(b.Collection, profile.Scope.TargetFolder) != nil {
		return errDAVSyncJobInput
	}
	fromURL, e := url.Parse(a.Collection)
	toURL, f := url.Parse(b.Collection)
	if e != nil || f != nil || strings.EqualFold(fromURL.Host, toURL.Host) {
		return errDAVSyncJobInput
	}
	engine, err := OpenNativeDAVSync(reg, data, readerPath, writerPath)
	if err != nil {
		return err
	}
	seal, err := json.Marshal(struct {
		Profile                                    davSyncJobProfile
		Reader, Writer, Data, ProfilePath, Journal string
		Revision                                   [32]byte
	}{profile, engine.reader.path, engine.writer.path, data, profilePath, journalPath, revision})
	if err != nil {
		return errDAVSyncJobInput
	}
	token := davSyncJobDigest(seal)
	root, err := openLocalPrivateInputRoot(journalPath)
	if err != nil {
		return errDAVSyncJobJournal
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil {
		return errDAVSyncJobJournal
	}
	journalIntact := func() bool {
		live, err := openLocalPrivateInputRoot(journalPath)
		if err != nil {
			return false
		}
		defer live.Close()
		info, err := live.Stat(".")
		return err == nil && os.SameFile(opened, info)
	}
	interval := time.Duration(profile.IntervalSeconds) * time.Second
	output := func(s *davSyncJobState, digest string) error {
		return json.NewEncoder(out).Encode(DAVSyncJobStatus{token, digest, a.Collection, b.Collection, profile.Scope, profile.IntervalSeconds, s})
	}
	if action == "inspect" || action == "status" {
		s, d, err := readDAVSyncJobState(root)
		if err != nil {
			return err
		}
		return output(s, d)
	}
	if action != "resume" && approved != token {
		return errDAVSyncJobChanged
	}

	check := func() error {
		if !journalIntact() {
			return errDAVSyncJobJournal
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		current, err := loadDAVSyncJobProfile(profilePath)
		if err != nil {
			return errDAVSyncJobChanged
		}
		old, _ := json.Marshal(profile)
		actual, _ := json.Marshal(current)
		if !bytes.Equal(old, actual) {
			return errDAVSyncJobChanged
		}
		_, latest, err := reg.Catalog()
		if err != nil || latest != revision {
			return errDAVSyncJobChanged
		}
		return nil
	}
	run := func(parent context.Context) (davsource.SyncReceipt, error) {
		ctx, cancel := context.WithTimeout(parent, 90*time.Second)
		defer cancel()
		plan, receipt, err := engine.Run(ctx, profile.Scope, "", check)
		if err != nil {
			return receipt, err
		}
		_, receipt, err = engine.Run(ctx, profile.Scope, plan.Digest, check)
		return receipt, err
	}
	var lastPrinted string
	step := func() (time.Duration, error) {
		if !journalIntact() {
			return 0, errDAVSyncJobJournal
		}
		lock, err := lockNativeDAVCatalog(root)
		if err != nil {
			return 0, err
		}
		defer lock.Close()
		state, digest, err := readDAVSyncJobState(root)
		if err != nil {
			return 0, err
		}
		now := time.Now().UTC()
		write := func(s davSyncJobState) error {
			if !journalIntact() {
				return errDAVSyncJobJournal
			}
			if err := writeDAVSyncJobState(root, s); err != nil {
				return err
			}
			confirm, d, err := readDAVSyncJobState(root)
			if err != nil || confirm == nil {
				return errDAVSyncJobJournal
			}
			expected, _ := json.Marshal(s)
			if davSyncJobDigest(expected) != d {
				return errDAVSyncJobJournal
			}
			state, digest = confirm, d
			return nil
		}
		if action == "arm" {
			if state != nil {
				return 0, errDAVSyncJobChanged
			}
			if err := check(); err != nil {
				return 0, err
			}
			if err := write(davSyncJobState{Version: 1, Job: token, Phase: "ready", Next: now}); err != nil {
				return 0, err
			}
			return 0, output(state, digest)
		}
		if state == nil || state.Job != token {
			return 0, errDAVSyncJobChanged
		}
		switch action {
		case "pause":
			if state.Phase != "ready" {
				return 0, ErrDAVSyncJobStopped
			}
			state.Phase = "paused"
			if err := write(*state); err != nil {
				return 0, err
			}
		case "resume":
			if !autoHex(approved, 64) || approved != digest || state.Phase == "ready" {
				return 0, errDAVSyncJobChanged
			}
			if err := check(); err != nil {
				return 0, err
			}
			if state.Phase == "attempting" {
				state.Last = davsource.SyncReceipt{State: "previous_attempt_unconfirmed", Copied: []davsource.SyncCopy{}}
			}
			state.Phase = "ready"
			state.Next = now.Add(interval)
			if err := write(*state); err != nil {
				return 0, err
			}
		case "tick", "watch":
			if err := check(); err != nil {
				return 0, err
			}
			_, err = advanceDAVSyncJob(ctx, *state, now, interval, write, run, func() time.Time { return time.Now().UTC() })
			if err != nil && !errors.Is(err, ErrDAVSyncJobStopped) {
				return 0, err
			}
		default:
			return 0, errDAVSyncJobInput
		}
		if digest != lastPrinted {
			if err := output(state, digest); err != nil {
				return 0, err
			}
			lastPrinted = digest
		}
		if action == "tick" || action == "watch" {
			if state.Phase != "ready" {
				return 0, ErrDAVSyncJobStopped
			}
		}
		if action != "watch" {
			return 0, nil
		}
		return max(time.Second, min(time.Until(state.Next), 10*time.Second)), nil
	}
	for {
		wait, err := step()
		if err != nil || wait == 0 {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

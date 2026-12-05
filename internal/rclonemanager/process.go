package rclonemanager

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// cappedBuffer never retains raw component stderr or an unbounded stdout.
// A rejected write terminates the pipe copier; the process still has a deadline
// and is always joined through Cmd.Run, including cancellation and pipe errors.
type cappedBuffer struct {
	bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, ErrUnavailable
	}
	return b.Buffer.Write(p)
}

type statsWriter struct {
	partial []byte
	value   Progress
	update  func(Progress)
}

func (w *statsWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(w.partial)+len(p) > 65536 {
				return 0, ErrUnavailable
			}
			w.partial = append(w.partial, p...)
			break
		}
		if len(w.partial)+i > 65536 {
			return 0, ErrUnavailable
		}
		w.partial = append(w.partial, p[:i]...)
		w.consume(w.partial)
		for j := range w.partial {
			w.partial[j] = 0
		}
		w.partial = w.partial[:0]
		p = p[i+1:]
	}
	return n, nil
}
func (w *statsWriter) consume(b []byte) {
	var v struct {
		Stats *struct{ Bytes, Transfers, Checks, Errors int64 }
	}
	if json.Unmarshal(b, &v) != nil {
		return
	}
	w.value.Events++
	if v.Stats != nil {
		w.value.Bytes = v.Stats.Bytes
		w.value.Transfers = v.Stats.Transfers
		w.value.Checks = v.Stats.Checks
		w.value.Errors = v.Stats.Errors
	}
	if w.update != nil {
		w.update(w.value)
	}
}
func exitCode(e error) int {
	if e == nil {
		return 0
	}
	if x, ok := e.(*exec.ExitError); ok {
		return x.ExitCode()
	}
	return -1
}
func (m *Manager) run(ctx context.Context, extraEnv, args []string, input io.Reader, update func(Progress)) ([]byte, error) {
	if e := m.checkBinary(); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, m.options.Timeout)
	defer cancel()
	stopAuthority := context.AfterFunc(m.options.Authority.Context(), cancel)
	defer stopAuthority()
	if m.life != nil {
		stopLife := context.AfterFunc(m.life, cancel)
		defer stopLife()
	}
	dir, e := os.MkdirTemp(filepath.Join(m.root, "commands"), "run-")
	if e != nil {
		return nil, ErrUnavailable
	}
	defer os.RemoveAll(dir)
	config := filepath.Join(dir, "rclone.conf")
	if e = os.WriteFile(config, nil, 0600); e != nil {
		return nil, ErrUnavailable
	}
	// Extra config contains only fixed crypt type and owned resource directory;
	// secrets are separate, short-lived env values and never command arguments.
	var env []string
	var configText strings.Builder
	for _, v := range extraEnv {
		if strings.HasPrefix(v, "CONFIG:") {
			configText.WriteString(strings.TrimPrefix(v, "CONFIG:"))
		} else {
			env = append(env, v)
		}
	}
	if configText.Len() > 0 {
		if e = os.WriteFile(config, []byte(configText.String()), 0600); e != nil {
			return nil, ErrUnavailable
		}
	}
	base := []string{"--config", config, "--cache-dir", filepath.Join(dir, "cache"), "--temp-dir", dir, "--use-json-log", "--log-level", "INFO", "--stats", "100ms", "--stats-log-level", "INFO", "--retries", "1", "--low-level-retries", "1", "--contimeout", "2s", "--timeout", "5s", "--transfers", "1", "--checkers", "1", "--disable", "ListR"}
	cmd := exec.CommandContext(ctx, m.binary, append(base, args...)...)
	cmd.Dir = dir
	cmd.WaitDelay = time.Second
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_CACHE_HOME=" + dir, "TMPDIR=" + dir, "LANG=C", "LC_ALL=C"}, env...)
	cmd.Stdin = input
	out := &cappedBuffer{max: 1 << 20}
	cmd.Stdout = out
	logs := &statsWriter{update: update}
	cmd.Stderr = logs
	e = cmd.Run()
	if len(logs.partial) > 0 {
		logs.consume(logs.partial)
		for i := range logs.partial {
			logs.partial[i] = 0
		}
	}
	if e != nil {
		return nil, e
	}
	return append([]byte(nil), out.Bytes()...), nil
}
func (m *Manager) arguments(ctx context.Context, r Request, dry bool) ([]string, []string, error) {
	var env []string
	endpoint := func(ref ResourceRef, name string) (string, error) {
		p, e := m.path(ref)
		if e != nil {
			return "", e
		}
		if ref.CryptCredential == "" {
			return p, nil
		}
		if m.options.Credentials == nil {
			return "", ErrUnavailable
		}
		pass, e := m.options.Credentials.CryptPassword(ctx, ref.CryptCredential)
		if e != nil {
			return "", ErrUnavailable
		}
		defer func() {
			for i := range pass {
				pass[i] = 0
			}
		}()
		if len(pass) < 1 || len(pass) > 1024 || bytes.ContainsAny(pass, "\r\n\x00") {
			return "", ErrInvalid
		}
		obscured, e := m.run(ctx, nil, []string{"obscure", "-"}, bytes.NewReader(pass), nil)
		if e != nil {
			return "", ErrUnavailable
		}
		secret := strings.TrimSpace(string(obscured))
		if len(secret) < 16 || strings.ContainsAny(secret, "\r\n\x00") {
			return "", ErrUnavailable
		}
		env = append(env, "CONFIG:["+name+"]\ntype = crypt\nremote = "+p+"\nfilename_encryption = standard\ndirectory_name_encryption = true\n", "RCLONE_CONFIG_"+strings.ToUpper(name)+"_PASSWORD="+secret)
		return name + ":", nil
	}
	s, e := endpoint(r.Source, "source")
	if e != nil {
		return nil, nil, e
	}
	op := string(r.Operation)
	if r.Operation == List {
		op = "lsjson"
	}
	args := []string{op, s}
	if r.Operation != List {
		d, e := endpoint(r.Destination, "destination")
		if e != nil {
			return nil, nil, e
		}
		args = append(args, d)
	} else {
		args = append(args, "--recursive")
	}
	if dry && (r.Operation == Copy || r.Operation == Sync) {
		args = append(args, "--dry-run")
	}
	if r.Operation == Check {
		args = append(args, "--download")
	}
	for _, f := range r.Filter.Include {
		args = append(args, "--include", f)
	}
	for _, f := range r.Filter.Exclude {
		args = append(args, "--exclude", f)
	}
	if r.BytesPerSecond > 0 {
		args = append(args, "--bwlimit", strconv.FormatInt(r.BytesPerSecond, 10)+"B")
	}
	// No args are accepted from a caller, no network/backend connection strings,
	// symlink following, external commands, no-check-certificate or exec remotes.
	return args, env, nil
}

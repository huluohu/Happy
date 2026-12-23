package core

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type stateWriter interface{ Save(diskState) error }
type fileStateWriter struct{ path string }

func (w fileStateWriter) Save(s diskState) error { return save(w.path, s) }

func load(path string) (diskState, error) {
	s := diskState{State: State{Schema: 2, Snapshots: []ConfigSnapshot{}, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}}, Keys: map[string]string{}}
	f, e := os.Open(path)
	if os.IsNotExist(e) {
		return s, nil
	}
	if e != nil {
		return s, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return s, e
	}
	if info.Size() > stateMaxBytes {
		return s, fmt.Errorf("state too large")
	}
	s.Schema = 0
	d := json.NewDecoder(io.LimitReader(f, stateMaxBytes))
	if e = d.Decode(&s); e != nil {
		return s, e
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return s, fmt.Errorf("invalid trailing state")
	}
	if !supportedStateSchema(s.Schema) {
		return s, fmt.Errorf("unsupported schema %d", s.Schema)
	}
	if !configurationHistoryValid(s) {
		return s, fail("configuration_history_invalid")
	}
	if !validFrontendTLSPolicies(s) {
		return s, fail("frontend_tls_state_invalid")
	}
	if s.Services == nil {
		s.Services = []Spec{}
	}
	if s.Jobs == nil {
		s.Jobs = []Job{}
	}
	if s.Audit == nil {
		s.Audit = []Audit{}
	}
	if s.Snapshots == nil {
		s.Snapshots = []ConfigSnapshot{}
	}
	if s.Keys == nil {
		s.Keys = map[string]string{}
	}
	return s, nil
}
func save(path string, s diskState) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if len(b) > stateMaxBytes {
		return fail("storage_limit")
	}
	return writePrivateFile(path, b)
}

// writePrivateFile replaces path with raw through a synced temporary file, so
// a reader never sees a partial one. The file is readable by its owner only.
func writePrivateFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Close()
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func clone(s diskState) diskState {
	b, _ := json.Marshal(s)
	var out diskState
	json.Unmarshal(b, &out)
	return out
}

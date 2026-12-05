package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/terminalmanager"
	"time"
)

// LoadTerminalManager is native operator configuration, never an HTTP input.
// Program identities and private cwd descriptors are retained by the manager.
func LoadTerminalManager(path string) (*terminalmanager.Manager, error) {
	raw, e := readLocalPrivateInput(path, 32<<10)
	if e != nil {
		return nil, fail("terminal_profiles_unavailable")
	}
	defer clear(raw)
	fields, e := wolExactObject(raw, []string{"version", "profiles", "limits"}, []string{"version", "profiles", "limits"})
	if e != nil {
		return nil, fail("terminal_profiles_invalid")
	}
	var version int
	if json.Unmarshal(fields["version"], &version) != nil || version != 1 {
		return nil, fail("terminal_profiles_invalid")
	}
	var entries []json.RawMessage
	if json.Unmarshal(fields["profiles"], &entries) != nil || len(entries) < 1 || len(entries) > 8 {
		return nil, fail("terminal_profiles_invalid")
	}
	profiles := make([]terminalmanager.Profile, 0, len(entries))
	for _, entry := range entries {
		f, e := wolExactObject(entry, []string{"name", "executable", "args", "directory"}, []string{"name", "executable", "args", "directory"})
		if e != nil {
			return nil, fail("terminal_profiles_invalid")
		}
		var p terminalmanager.Profile
		if json.Unmarshal(f["name"], &p.Name) != nil || !namePattern.MatchString(p.Name) || json.Unmarshal(f["executable"], &p.Executable) != nil || json.Unmarshal(f["directory"], &p.Directory) != nil {
			return nil, fail("terminal_profiles_invalid")
		}
		var args []json.RawMessage
		if json.Unmarshal(f["args"], &args) != nil || len(args) > 16 {
			return nil, fail("terminal_profiles_invalid")
		}
		p.Args = []string{}
		for _, a := range args {
			var s string
			if bytes.Equal(bytes.TrimSpace(a), []byte("null")) || json.Unmarshal(a, &s) != nil {
				return nil, fail("terminal_profiles_invalid")
			}
			p.Args = append(p.Args, s)
		}
		profiles = append(profiles, p)
	}
	limits, e := wolExactObject(fields["limits"], []string{"durationSeconds", "inputBytes", "outputBytes"}, []string{"durationSeconds", "inputBytes", "outputBytes"})
	if e != nil {
		return nil, fail("terminal_profiles_invalid")
	}
	var seconds, input, output int
	if json.Unmarshal(limits["durationSeconds"], &seconds) != nil || json.Unmarshal(limits["inputBytes"], &input) != nil || json.Unmarshal(limits["outputBytes"], &output) != nil || seconds < 1 || seconds > 600 || input < 1 || input > 1<<20 || output < 4096 || output > 8<<20 {
		return nil, fail("terminal_profiles_invalid")
	}
	m, e := terminalmanager.New(profiles, terminalmanager.Limits{Duration: time.Duration(seconds) * time.Second, InputBytes: input, OutputBytes: output})
	if e != nil {
		return nil, fail("terminal_profiles_unavailable")
	}
	return m, nil
}

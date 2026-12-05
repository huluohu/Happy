//go:build linux

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeSMBProfileRejectsManagementDataAndUntrustedShape(t *testing.T) {
	base := t.TempDir()
	data, shared, secrets := filepath.Join(base, "data"), filepath.Join(base, "shared"), filepath.Join(base, "secrets")
	for _, path := range []string{data, shared, secrets} {
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	profile := filepath.Join(secrets, "smb-profile.json")
	credential := filepath.Join(secrets, "smb-credential.json")
	if e := os.WriteFile(credential, []byte(`{"username":"fixture","password":"0123456789abcdefghijklmnopqrstuv"}`), 0600); e != nil {
		t.Fatal(e)
	}
	valid := map[string]any{"version": 1, "directory": shared, "credentialFile": credential, "port": 14445}
	save := func(in map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(in)
		if e := os.WriteFile(profile, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save(valid)
	if got, e := LoadNativeSMBProfile(profile, data, "16666"); e != nil || got.Port != 14445 || got.Directory != shared || got.CredentialFile != credential {
		t.Fatal("cannot load exact owned profile", e)
	}
	valid["directory"] = data
	save(valid)
	if _, e := LoadNativeSMBProfile(profile, data, "16666"); e == nil {
		t.Fatal("export would disclose management data")
	}
	valid["directory"] = base
	save(valid)
	if _, e := LoadNativeSMBProfile(profile, data, "16666"); e == nil {
		t.Fatal("parent can also export management data")
	}
	valid["directory"] = shared
	valid["port"] = 16666
	save(valid)
	if _, e := LoadNativeSMBProfile(profile, data, "16666"); e == nil {
		t.Fatal("management and SMB port conflict")
	}
	valid["port"] = 14445
	valid["guest"] = true
	save(valid)
	if _, e := LoadNativeSMBProfile(profile, data, "16666"); e == nil {
		t.Fatal("unknown/guest field was admitted")
	}
	delete(valid, "guest")
	save(valid)
	if e := os.Chmod(profile, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadNativeSMBProfile(profile, data, "16666"); e == nil {
		t.Fatal("world-readable profile was admitted")
	}
}

func TestNativeSMBAdditionalSharesAcceptOnlyDistinctOwnedSources(t *testing.T) {
	base := t.TempDir()
	dirs := map[string]string{}
	for _, name := range []string{"data", "main", "other", "third", "private"} {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		dirs[name] = dir
	}
	nested := filepath.Join(dirs["main"], "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(dirs["private"], "cred.json")
	if err := os.WriteFile(credential, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(dirs["private"], "smb.json")
	teamKey := filepath.Join(dirs["private"], "team.json")
	badKey := filepath.Join(dirs["main"], "inside-main.json")
	for _, path := range []string{teamKey, badKey} {
		if e := os.WriteFile(path, []byte("{}"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range []struct {
		name       string
		additional any
		ok         bool
	}{
		{"valid", []map[string]any{{"name": "team", "directory": dirs["other"]}, {"name": "archive", "directory": dirs["third"]}}, true},
		{"split_account", []map[string]any{{"name": "team", "directory": dirs["other"], "credentialFile": teamKey}}, true},
		{"additional_reader", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": []string{teamKey}}}, true},
		{"additional_reader_source_leak", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": []string{badKey}}}, false},
		{"additional_reader_duplicate", []map[string]any{{"name": "team", "directory": dirs["other"], "credentialFile": teamKey, "readerCredentialFiles": []string{teamKey}}}, false},
		{"additional_reader_primary", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": []string{credential}}}, false},
		{"additional_reader_excess", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": []string{teamKey, badKey, credential}}}, false},
		{"additional_reader_empty", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": []string{}}}, false},
		{"additional_reader_null", []map[string]any{{"name": "team", "directory": dirs["other"], "readerCredentialFiles": nil}}, false},
		{"credential_inside_other_share", []map[string]any{{"name": "team", "directory": dirs["other"], "credentialFile": badKey}}, false},
		{"empty_credential", []map[string]any{{"name": "team", "directory": dirs["other"], "credentialFile": ""}}, false},
		{"duplicate_name", []map[string]any{{"name": "team", "directory": dirs["other"]}, {"name": "team", "directory": dirs["third"]}}, false},
		{"duplicate_directory", []map[string]any{{"name": "team", "directory": dirs["other"]}, {"name": "archive", "directory": dirs["other"]}}, false},
		{"nested_primary", []map[string]any{{"name": "team", "directory": nested}}, false},
		{"private", []map[string]any{{"name": "team", "directory": dirs["private"]}}, false},
		{"data", []map[string]any{{"name": "team", "directory": dirs["data"]}}, false},
		{"reserved", []map[string]any{{"name": "happy", "directory": dirs["other"]}}, false},
		{"case", []map[string]any{{"name": "Team", "directory": dirs["other"]}}, false},
		{"unknown_field", []map[string]any{{"name": "team", "directory": dirs["other"], "write": true}}, false},
		{"null", nil, false},
		{"empty", []any{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"version": 1, "directory": dirs["main"], "credentialFile": credential, "port": 14445, "additionalShares": tc.additional})
			if err := os.WriteFile(profile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadNativeSMBProfile(profile, dirs["data"], "16666")
			if (err == nil) != tc.ok {
				t.Fatalf("got %v for %s, expected allowed=%t", err, tc.name, tc.ok)
			}
		})
	}
}

func TestNativeSMBDefaultReaderFilesAreExplicitAndOutsideEveryShare(t *testing.T) {
	base := t.TempDir()
	data, main, team, secrets := filepath.Join(base, "data"), filepath.Join(base, "main"), filepath.Join(base, "team"), filepath.Join(base, "private")
	for _, directory := range []string{data, main, team, secrets} {
		if e := os.Mkdir(directory, 0700); e != nil {
			t.Fatal(e)
		}
	}
	profile := filepath.Join(secrets, "profile.json")
	primary := filepath.Join(secrets, "primary.json")
	reader := filepath.Join(secrets, "reviewer.json")
	second := filepath.Join(secrets, "second.json")
	inside := filepath.Join(team, "belongs-to-share.json")
	for _, file := range []string{primary, reader, second, inside} {
		if e := os.WriteFile(file, []byte("{}"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range []struct {
		name    string
		readers any
		extra   string
		ok      bool
	}{
		{"default-only reader", []string{reader}, "", true},
		{"two default-only readers", []string{reader, second}, "", true},
		{"reuses primary", []string{primary}, "", false},
		{"reuses extra share credential", []string{reader}, reader, false},
		{"inside any exported share", []string{inside}, "", false},
		{"empty", []string{}, "", false},
		{"null", nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]any{"name": "team", "directory": team}
			if tc.extra != "" {
				extra["credentialFile"] = tc.extra
			}
			raw, _ := json.Marshal(map[string]any{"version": 1, "directory": main, "credentialFile": primary, "port": 14445,
				"readerCredentialFiles": tc.readers, "additionalShares": []any{extra}})
			if e := os.WriteFile(profile, raw, 0600); e != nil {
				t.Fatal(e)
			}
			_, e := LoadNativeSMBProfile(profile, data, "16666")
			if (e == nil) != tc.ok {
				t.Fatalf("profile allowed=%t, expected %t (%v)", e == nil, tc.ok, e)
			}
		})
	}
}

func TestNativeSMBPrivateLANHasOneExactIPv4Peer(t *testing.T) {
	root := t.TempDir()
	data, public, private := filepath.Join(root, "data"), filepath.Join(root, "shared"), filepath.Join(root, "private")
	for _, dir := range []string{data, public, private} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cred, profile := filepath.Join(private, "reader.json"), filepath.Join(private, "startup.json")
	if err := os.WriteFile(cred, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, raw string
		allow     bool
	}{
		{"selected", `{"address":"192.168.57.10","client":"192.168.57.21"}`, true},
		{"null", `null`, false},
		{"empty", `{}`, false},
		{"wildcard", `{"address":"0.0.0.0","client":"192.168.57.21"}`, false},
		{"same", `{"address":"192.168.57.21","client":"192.168.57.21"}`, false},
		{"network", `{"address":"192.168.57.10","client":"192.168.57.0/24"}`, false},
		{"public", `{"address":"192.168.57.10","client":"8.8.8.8"}`, false},
		{"loopback", `{"address":"192.168.57.10","client":"127.0.0.1"}`, false},
		{"mapped", `{"address":"192.168.57.10","client":"::ffff:192.168.57.21"}`, false},
		{"dns", `{"address":"smb.lan","client":"192.168.57.21"}`, false},
		{"override", `{"address":"192.168.57.10","client":"192.168.57.21","encrypt":false}`, false},
		{"duplicate", `{"address":"192.168.57.10","client":"192.168.57.21","client":"192.168.57.22"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"version": 1, "directory": public, "credentialFile": cred, "port": 14445, "privateLAN": json.RawMessage(tc.raw)})
			if err := os.WriteFile(profile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadNativeSMBProfile(profile, data, "16666")
			if (err == nil) != tc.allow {
				t.Fatalf("allowed=%t: %v", tc.allow, err)
			}
		})
	}
}

func TestNativeSMBProfileExplicitPersistentWorkspace(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"data", "published", "team", "secrets"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	makeSecret := func(name string) string {
		p := filepath.Join(dir, "secrets", name)
		if err := os.WriteFile(p, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mainKey, writer, reader, profile := makeSecret("main.json"), makeSecret("writer.json"), makeSecret("reader.json"), makeSecret("profile.json")
	data, team := filepath.Join(dir, "data"), filepath.Join(dir, "team")
	base := map[string]any{"version": 1, "port": 14445, "directory": filepath.Join(dir, "published"), "credentialFile": mainKey}
	test := func(variant any, private any, valid bool) {
		t.Helper()
		base["persistentWorkspace"] = variant
		if private != nil {
			base["privateLAN"] = private
		} else {
			delete(base, "privateLAN")
		}
		b, _ := json.Marshal(base)
		if err := os.WriteFile(profile, b, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadNativeSMBProfile(profile, data, "16666")
		if (err == nil) != valid {
			t.Fatalf("admission failure: wanted valid %t, got %v", valid, err)
		}
	}
	valid := map[string]any{"name": "project-files", "directory": team, "writerCredentialFile": writer, "readerCredentialFiles": []string{reader}}
	test(valid, nil, true)
	third := makeSecret("second-writer.json")
	valid["additionalWriterCredentialFiles"] = []string{third}
	test(valid, nil, false)
	valid["backend"] = "directory"
	test(valid, nil, true)
	lan := map[string]string{"address": "192.168.1.8", "client": "192.168.1.9"}
	test(valid, lan, false)
	valid["privateLANWritable"] = true
	test(valid, nil, false)
	test(valid, lan, true)
	valid["privateLANWritable"] = false
	test(valid, lan, false)
	delete(valid, "privateLANWritable")
	valid["additionalWriterCredentialFiles"] = []string{reader}
	test(valid, nil, false)
	delete(valid, "additionalWriterCredentialFiles")
	delete(valid, "backend")
	test(valid, map[string]string{"address": "192.168.1.8", "client": "192.168.1.9"}, false)
	test(nil, nil, false)
	valid["readerCredentialFiles"] = []string{writer}
	test(valid, nil, false)
	valid["readerCredentialFiles"] = []string{reader}
	valid["directory"] = data
	test(valid, nil, false)
	valid["directory"] = team
	valid["writerCredentialFile"] = mainKey
	test(valid, nil, false)
}

package cloudstorage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const quarkFixtureFolder = "approved"

func quarkFixtureLine(action, kind string, code int, data any) string {
	raw, err := json.Marshal(map[string]any{"type": kind, "code": code, "action": action, "data": data})
	if err != nil {
		panic(err)
	}
	return string(raw) + "\n"
}

func quarkFixtureWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func quarkFixtureStage(t *testing.T) *os.Root {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"browse", ".quarkclouddrive"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stage.Close() })
	return stage
}

func quarkFixtureBrowse(path, parent string, count int, more bool) []byte {
	return []byte(quarkFixtureLine("browse", "result", 0, map[string]any{
		"file_path": path, "parent_fid": parent, "count": count, "hasMore": more,
	}))
}

func TestQuarkBrowseRequiresCompleteScopedArtifact(t *testing.T) {
	stage := quarkFixtureStage(t)
	path := filepath.Join(stage.Name(), "browse", "all.jsonl")
	dir := `{"fid":"sub","parent_fid":"approved","filename":"子目录","file_type":"0"}` + "\n"
	file := `{"fid":"pref|fileA","parent_fid":"approved","filename":"报告.pdf","file_type":"1","size":3}` + "\n"
	quarkFixtureWrite(t, path, dir+file)
	good := quarkFixtureBrowse(path, quarkFixtureFolder, 2, false)
	v, err := quarkBrowseContract(stage, nil, good, quarkFixtureFolder)
	if err != nil || v.Coverage != AuthorizedSubset || len(v.Entries) != 2 || v.Entries[0].Kind != KindFolder || v.Entries[1] != (Entry{ID: "pref|fileA", Name: "报告.pdf", Kind: KindBinary, Bytes: 3}) {
		t.Fatalf("complete output: %+v %v", v, err)
	}
	for _, test := range []struct {
		name, content, folder string
		output                []byte
		exit                  error
	}{
		{"process failed with staged prefix", file, quarkFixtureFolder, good, errors.New("exit status 1")},
		{"missing browse completion", file, quarkFixtureFolder, nil, nil},
		{"unexpected trailing stdout", dir + file, quarkFixtureFolder, append(append([]byte(nil), good...), good...), nil},
		{"pagination unfinished", file, quarkFixtureFolder, quarkFixtureBrowse(path, quarkFixtureFolder, 1, true), nil},
		{"count mismatch", file, quarkFixtureFolder, good, nil},
		{"other folder receipt", dir + file, quarkFixtureFolder, quarkFixtureBrowse(path, "other", 2, false), nil},
		{"global root", dir + file, "0", good, nil},
		{"line from unrelated folder", dir + strings.Replace(file, "approved", "other", 1), quarkFixtureFolder, good, nil},
		{"duplicate FID alias", file + strings.Replace(file, "pref|", "new|", 1), quarkFixtureFolder, good, nil},
		{"conflicting duplicate JSON keys", dir + strings.Replace(file, `"parent_fid":"approved"`, `"parent_fid":"other","PARENT_FID":"approved"`, 1), quarkFixtureFolder, good, nil},
		{"missing binary size", dir + strings.Replace(file, `,"size":3`, "", 1), quarkFixtureFolder, good, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			quarkFixtureWrite(t, path, test.content)
			bad, err := quarkBrowseContract(stage, test.exit, test.output, test.folder)
			if err == nil || bad.Entries != nil || bad.Coverage != "" {
				t.Fatalf("partial or invalid output published: %+v, %v", bad, err)
			}
		})
	}
	quarkFixtureWrite(t, path, "")
	empty, err := quarkBrowseContract(stage, nil, quarkFixtureBrowse(path, quarkFixtureFolder, 0, false), quarkFixtureFolder)
	if err != nil || empty.Entries == nil || len(empty.Entries) != 0 {
		t.Fatalf("verified empty folder: %+v %v", empty, err)
	}
}

func TestQuarkBrowseFixtureConsumesMultiplePagesWithoutTrustingPreviewOrPath(t *testing.T) {
	stage := quarkFixtureStage(t)
	safe := filepath.Join(stage.Name(), "browse", "complete.jsonl")
	var artifact strings.Builder
	for i := 0; i < 203; i++ {
		fmt.Fprintf(&artifact, "{\"fid\":\"file-%d\",\"parent_fid\":\"approved\",\"filename\":\"文档-%d\",\"file_type\":\"1\",\"size\":%d}\n", i, i, i)
	}
	quarkFixtureWrite(t, safe, artifact.String())
	complete := []byte(quarkFixtureLine("browse", "result", 0, map[string]any{
		"file_path": safe, "parent_fid": quarkFixtureFolder, "count": 203, "hasMore": false,
		"file_list": []any{map[string]string{"fid": "outside-preview"}},
	}))
	out, err := quarkBrowseContract(stage, nil, complete, quarkFixtureFolder)
	if err != nil || len(out.Entries) != 203 || out.Entries[0].ID != "file-0" ||
		out.Entries[202].ID != "file-202" || out.Entries[202].Bytes != 202 {
		t.Fatalf("verified artifact mismatch, got %d rows, err %v", len(out.Entries), err)
	}
	outside := filepath.Join(t.TempDir(), "outside.jsonl")
	quarkFixtureWrite(t, outside, artifact.String())
	link := filepath.Join(stage.Name(), "browse", "link.jsonl")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, denied := range []string{outside, link, filepath.Join(stage.Name(), "browse") + "/../outside.jsonl", "browse/complete.jsonl"} {
		out, err := quarkBrowseContract(stage, nil, quarkFixtureBrowse(denied, quarkFixtureFolder, 203, false), quarkFixtureFolder)
		if err == nil || out.Entries != nil {
			t.Fatalf("accepted path from outside private job stage: %q", denied)
		}
	}
	if out, err := quarkBrowseContract(stage, nil, quarkFixtureBrowse(safe, quarkFixtureFolder, 0, false), quarkFixtureFolder); err == nil || out.Entries != nil {
		t.Fatal("nonempty artifact accepted as verified empty")
	}
}

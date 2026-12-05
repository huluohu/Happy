package davsource

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestRecursiveSnapshotIncludesEmptyDirectoriesAndRechecksEveryLeaf(t *testing.T) {
	for _, mode := range []string{"complete", "changed-subfolder", "ambiguous", "too-deep", "withdrawn"} {
		t.Run(mode, func(t *testing.T) {
			dir := func(n string) Entry { return Entry{Name: n, Directory: true} }
			file := func(n string) Entry { return Entry{Name: n, ETag: `"v1"`} }
			fs := map[string][]Entry{"": {dir("工作 文件"), dir("空目录")}, "工作 文件": {file("审批 表.bin")}, "空目录": {}}
			if mode == "ambiguous" {
				fs[""] = append(fs[""], file("空目录"))
			}
			if mode == "too-deep" {
				fs["工作 文件"] = []Entry{dir("a")}
				fs["工作 文件/a"] = []Entry{dir("b")}
				fs["工作 文件/a/b"] = []Entry{dir("c")}
				fs["工作 文件/a/b/c"] = []Entry{dir("d")}
			}
			want := []byte{0, 255, 48}
			n, gets := 0, 0
			check := func() error {
				if mode == "withdrawn" && gets == 1 {
					return ErrAccessDenied
				}
				return nil
			}
			list := func(_ context.Context, p []string) ([]Entry, error) {
				k := strings.Join(p, "/")
				n++
				rows, ok := fs[k]
				if !ok {
					t.Fatalf("unexpected path: %q", k)
				}
				r := slices.Clone(rows)
				if mode == "changed-subfolder" && n > 3 && k == "工作 文件" {
					r[0].ETag = `"v2"`
				}
				return r, nil
			}
			fetch := func(_ context.Context, p []string, e Entry, _ int64, w io.Writer) error {
				gets++
				if strings.Join(p, "/") != "工作 文件" || e.Name != "审批 表.bin" || e.ETag != `"v1"` {
					t.Fatal("unexpected fetch", p, e)
				}
				_, err := w.Write(want)
				return err
			}
			var buf bytes.Buffer
			count, dirs, total, err := StageTreeSnapshot(t.Context(), &buf, "dav-source", "季度", check, list, fetch)
			switch mode {
			case "changed-subfolder":
				if !errors.Is(err, ErrRevisionChanged) {
					t.Fatal(err)
				}
				return
			case "withdrawn":
				if !errors.Is(err, ErrAccessDenied) {
					t.Fatal(err)
				}
				return
			case "ambiguous", "too-deep":
				if !errors.Is(err, ErrSnapshotIneligible) || gets != 0 || buf.Len() != 0 {
					t.Fatal(err, gets, buf.Len())
				}
				return
			}
			if err != nil || count != 1 || dirs != 2 || total != 3 || n != 6 || gets != 1 {
				t.Fatal(err, count, dirs, total, n, gets)
			}
			z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
			if err != nil {
				t.Fatal(err)
			}
			names := make([]string, 0, len(z.File))
			for _, f := range z.File {
				names = append(names, f.Name)
			}
			if !slices.Equal(names, []string{"files/工作 文件/", "files/空目录/", "files/工作 文件/审批 表.bin", "manifest.json"}) {
				t.Fatal(names)
			}
			f, err := z.Open(names[2])
			if err != nil {
				t.Fatal(err)
			}
			g, err := io.ReadAll(f)
			f.Close()
			if err != nil || !bytes.Equal(g, want) {
				t.Fatal(err, g)
			}
			f, err = z.Open("manifest.json")
			if err != nil {
				t.Fatal(err)
			}
			m, err := io.ReadAll(f)
			f.Close()
			if err != nil || !strings.Contains(string(m), `"version":2`) || !strings.Contains(string(m), `"name":"工作 文件/审批 表.bin"`) {
				t.Fatal(err, string(m))
			}
		})
	}
}

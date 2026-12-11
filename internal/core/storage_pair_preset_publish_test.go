package core

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestStoragePresetPublishCustodyAndSyncBoundary(t *testing.T) {
	const state, preset, staged = "state.json", "baidu-pair-preset-v1.json", ".pair-preset-owned"
	old, next := []byte("old exact paused preset bytes"), []byte("new exact paused preset bytes")
	sentinel := []byte("unrelated application state")
	fault := errors.New("owned injected sync/rename failure")
	for _, mode := range []string{"short", "file-sync", "rename", "parent-sync", "committed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for k, raw := range map[string][]byte{state: sentinel, preset: old} {
				if err := os.WriteFile(filepath.Join(dir, k), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			ops := storagePresetPublisher()
			renames, parentSyncs := 0, 0
			ops.rename = func(root *os.Root, from, to string) error {
				renames++
				if mode == "rename" {
					return fault
				}
				return root.Rename(from, to)
			}
			ops.syncParent = func(root *os.Root) error {
				parentSyncs++
				raw, err := root.ReadFile(preset)
				if err != nil || !bytes.Equal(raw, next) {
					t.Fatal("directory sync did not observe exactly the staged bytes", err)
				}
				if mode == "parent-sync" {
					return fault
				}
				return syncBaiduPresetRoot(root)
			}
			if mode == "short" {
				ops.write = func(f *os.File, raw []byte) (int, error) { return f.Write(raw[:len(raw)/2]) }
			}
			if mode == "file-sync" {
				ops.syncFile = func(*os.File) error { return fault }
			}
			err = publishStoragePreset(root, preset, staged, next, ops)
			want, wantErr, wantRename, wantSync := old, fault, 0, 0
			switch mode {
			case "short":
				wantErr = io.ErrShortWrite
			case "rename":
				wantRename = 1
			case "parent-sync":
				want, wantErr, wantRename, wantSync = next, ErrStoragePresetDurabilityUnknown, 1, 1
			case "committed":
				want, wantErr, wantRename, wantSync = next, nil, 1, 1
			}
			if !errors.Is(err, wantErr) || renames != wantRename || parentSyncs != wantSync {
				t.Errorf("publication stages or certainty differ: rename=%d sync-parent=%d error=%v", renames, parentSyncs, err)
			}
			raw, err := root.ReadFile(preset)
			if err != nil || !bytes.Equal(raw, want) {
				t.Errorf("wrong observable preset bytes: %q (%v)", raw, err)
			}
			other, err := root.ReadFile(state)
			if err != nil || !bytes.Equal(other, sentinel) {
				t.Fatal("publishing preset touched application state", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatal("staged file survived or unrelated contents changed", err)
			}
		})
	}
}

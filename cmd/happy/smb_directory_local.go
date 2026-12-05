package main

import (
	"bytes"
	"os"
	"path"

	filesystem "github.com/go-filesystems/interface"
	"happy.local/happy/internal/core"
)

type smbLocalDirectoryEntry struct {
	name       string
	fileNumber uint64
	data       []byte
	dir        bool
}

type smbLocalDirectory struct {
	smbLocalSnapshot // every mutation stays denied
	all              map[string]smbLocalDirectoryEntry
	children         map[string][]filesystem.DirEntry
}

func newSMBLocalDirectory(entries []core.SMBDirectoryMember) *smbLocalDirectory {
	f := &smbLocalDirectory{all: map[string]smbLocalDirectoryEntry{"/": {dir: true, fileNumber: 1}}, children: map[string][]filesystem.DirEntry{}}
	for i, row := range entries {
		key := core.SMBDirectoryLookupKey(row.Path)
		e := smbLocalDirectoryEntry{name: path.Base(row.Path), fileNumber: uint64(i + 2), data: row.Data, dir: row.Directory}
		f.all[key] = e
		kind := uint8(1)
		if e.dir {
			kind = 2
		}
		parent := core.SMBDirectoryLookupKey(path.Dir(row.Path))
		f.children[parent] = append(f.children[parent], filesystem.NewDirEntry(e.fileNumber, e.name, kind))
	}
	return f
}

func (f *smbLocalDirectory) ReadFile(filename string) ([]byte, error) {
	entry, ok := f.all[core.SMBDirectoryLookupKey(filename)]
	if !ok || entry.dir {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(entry.data), nil
}
func (f *smbLocalDirectory) ListDir(filename string) ([]filesystem.DirEntry, error) {
	key := core.SMBDirectoryLookupKey(filename)
	if entry, ok := f.all[key]; !ok || !entry.dir {
		return nil, os.ErrNotExist
	}
	return append([]filesystem.DirEntry(nil), f.children[key]...), nil
}
func (f *smbLocalDirectory) Stat(filename string) (filesystem.Stat, error) {
	entry, ok := f.all[core.SMBDirectoryLookupKey(filename)]
	if !ok {
		return nil, os.ErrNotExist
	}
	if entry.dir {
		return filesystem.NewStat(0o040500, 0, entry.fileNumber), nil
	}
	return filesystem.NewStat(0o100400, uint64(len(entry.data)), entry.fileNumber), nil
}

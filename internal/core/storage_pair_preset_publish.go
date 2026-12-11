package core

import (
	"errors"
	"io"
	"os"
)

// ErrStoragePresetDurabilityUnknown means rename completed but directory sync
// was not confirmed. Read back; do not replay the original save.
var ErrStoragePresetDurabilityUnknown = errors.New("storage_pair_preset_durability_unknown")

type storagePresetPublishOps struct {
	write      func(*os.File, []byte) (int, error)
	syncFile   func(*os.File) error
	rename     func(*os.Root, string, string) error
	syncParent func(*os.Root) error
}

func storagePresetPublisher() storagePresetPublishOps {
	return storagePresetPublishOps{(*os.File).Write, (*os.File).Sync, (*os.Root).Rename, syncBaiduPresetRoot}
}

func syncBaiduPresetRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func publishStoragePreset(root *os.Root, file, staged string, wire []byte, ops storagePresetPublishOps) error {
	f, err := root.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(staged)
	defer f.Close()
	n, err := ops.write(f, wire)
	if err != nil {
		return err
	}
	if n != len(wire) {
		return io.ErrShortWrite
	}
	if err = ops.syncFile(f); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = ops.rename(root, staged, file); err != nil {
		return err
	}
	if ops.syncParent(root) != nil {
		return ErrStoragePresetDurabilityUnknown
	}
	return nil
}

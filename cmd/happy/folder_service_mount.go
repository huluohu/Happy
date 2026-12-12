package main

import (
	"errors"
	"flag"
	"runtime"

	"happy.local/happy/internal/core"
)

type serviceFolderMount struct {
	root localAIPathFlag
}

func registerServiceFolderMount(fs *flag.FlagSet) *serviceFolderMount {
	m := &serviceFolderMount{}
	fs.Var(&m.root, "require-enrolled-media-root", "native split-storage service only: require this exact enrolled user-files mount")
	return m
}

func (m *serviceFolderMount) check(fs *flag.FlagSet, data string) error {
	if m.root.count == 0 {
		return nil
	}
	conflict := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "identity-action", "identity-input", "container-bind", "container-management-network", "recovery-inspect":
			conflict = true
		}
	})
	if m.root.count != 1 || runtime.GOOS != "linux" || conflict || fs.NArg() != 0 {
		return errors.New("invalid_enrolled_folder_mount_requirement")
	}
	return core.RequireNativeFolderEnrollmentRoot(data, m.root.value)
}

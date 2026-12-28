package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"happy.local/happy/internal/firstrun"
)

// containerInitCommand prepares the two mounted directories before the
// service starts. The image runs it once as root and the service then runs
// unprivileged; repeating it only repairs ownership and modes.
const containerInitCommand = "container-init"

// The image's unprivileged service account.
const containerServiceUID, containerServiceGID = 10001, 10001

// containerStoragePath is where the Compose files mount the dedicated
// user-files directory beside the application volume.
const containerStoragePath = "/var/lib/happy-storage"

var errContainerInitUsage = errors.New("container_init_usage")

// containerInitRequested recognizes only the exact reserved command, wherever
// it appears, so a misplaced token never falls through into service startup.
func containerInitRequested(args []string) bool {
	return slices.Contains(args, containerInitCommand)
}

// flagValue returns the value of a single-occurrence flag, or the empty
// string when the flag is absent.
func flagValue(args []string, name string) string {
	for index, arg := range args {
		if arg == name && index+1 < len(args) {
			return args[index+1]
		}
	}
	return ""
}

// containerAutoInitAndDrop collapses the two-container deployment into one:
// when the image entrypoint starts the service as root inside a container,
// it performs the same once-per-start initialization the dedicated init
// container ran, then permanently drops to the image's unprivileged service
// account before anything is opened. A non-root start or a non-container
// invocation proceeds unchanged.
func containerAutoInitAndDrop(args []string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || !slices.Contains(args, "-container-bind") ||
		containerInitRequested(args) {
		return nil
	}
	data, origin := flagValue(args, "-data"), flagValue(args, "-management-origin")
	if data == "" || origin == "" {
		return nil
	}
	initArgs := []string{"-data", data, "-storage", containerStoragePath, "-management-origin", origin}
	if e := runContainerInit(initArgs, containerServiceUID, containerServiceGID, os.Stdout, os.Stderr); e != nil {
		return e
	}
	if e := syscall.Setgroups([]int{containerServiceGID}); e != nil {
		return e
	}
	if e := syscall.Setgid(containerServiceGID); e != nil {
		return e
	}
	return syscall.Setuid(containerServiceUID)
}

func runContainerInit(args []string, uid, gid int, stdout, stderr io.Writer) error {
	opts := flag.NewFlagSet(containerInitCommand, flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	var data, storage, origin localAIPathFlag
	opts.Var(&data, "data", "application directory mounted at /var/lib/happy")
	opts.Var(&storage, "storage", "separate user-files directory mounted at /var/lib/happy-storage")
	opts.Var(&origin, "management-origin", "management origin the generated certificate must match")
	if opts.Parse(args) != nil || opts.NArg() != 0 || data.count != 1 || storage.count != 1 || origin.count != 1 ||
		!filepath.IsAbs(data.value) || !filepath.IsAbs(storage.value) {
		return errContainerInitUsage
	}
	result, e := firstrun.Init(firstrun.InitOptions{App: data.value, Storage: storage.value, Origin: origin.value, UID: uid, GID: gid})
	if e != nil {
		return e
	}
	status := "preserved"
	if result.FirstRun {
		status = "initialized"
		if _, e = io.WriteString(stderr, "Happy: application directory initialized. Open the management address in a browser to create the first administrator.\n"); e != nil {
			return e
		}
	}
	return json.NewEncoder(stdout).Encode(struct {
		Status   string `json:"status"`
		FirstRun bool   `json:"firstRun"`
	}{status, result.FirstRun})
}

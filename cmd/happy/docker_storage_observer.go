package main

import (
	"errors"
	"io"
	"strconv"
	"strings"
)

const dockerStorageObserveCommand = "docker-storage-observe"

var errDockerStorageObserverUsage = errors.New("docker_storage_observer_expected_fixed_selection")

func runDockerStorageObserver(args []string, out io.Writer) error {
	return runDockerStorageObserverWith(args, out, observeDockerStorage)
}

func runDockerStorageObserverWith(args []string, out io.Writer, observe func([]string, io.Writer) error) error {
	if len(args) != 6 || out == nil || observe == nil {
		return errDockerStorageObserverUsage
	}
	var values [6]string
	for _, arg := range args {
		// The longest defined prefix plus uint64 representation fits here.
		if len(arg) > 40 {
			return errDockerStorageObserverUsage
		}
		key, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" {
			return errDockerStorageObserverUsage
		}
		var index int
		switch key {
		case "--protocol":
			index = 0
			if value != "1" {
				return errDockerStorageObserverUsage
			}
		case "--role":
			index = 1
			if value != "app" && value != "media" {
				return errDockerStorageObserverUsage
			}
		case "--pid1-start-ticks":
			index = 2
		case "--device":
			index = 3
		case "--inode":
			index = 4
		case "--mount-id":
			index = 5
		default:
			return errDockerStorageObserverUsage
		}
		if values[index] != "" {
			return errDockerStorageObserverUsage
		}
		if index >= 2 {
			number, err := strconv.ParseUint(value, 10, 64)
			if err != nil || strconv.FormatUint(number, 10) != value || (index != 3 && number == 0) {
				return errDockerStorageObserverUsage
			}
		}
		values[index] = value
	}
	// Exact six unique flags implies all slots are present; pass only the
	// canonical fixed-role protocol, not raw arguments or a caller path.
	return observe(append([]string{"snapshot"}, values[:]...), out)
}

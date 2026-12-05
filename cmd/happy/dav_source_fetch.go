package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"happy.local/happy/internal/davsource"
)

const davSourceFetchCommand = "dav-source-fetch"

var (
	errDAVSourceFetchUsage       = errors.New("dav_source_usage")
	errDAVDestinationUnavailable = errors.New("dav_source_destination_unavailable")
	errDAVDestinationExists      = errors.New("dav_source_destination_exists")
	errDAVDestinationUncertain   = errors.New("dav_source_destination_uncertain")
)

func runDAVSourceFetch(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceFetchCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	file := fs.String("file", "", "")
	dest := fs.String("output", "", "")
	sum := fs.String("sha256", "", "")
	match := fs.String("if-match", "", "")
	capFlag := 0
	maxBytes := davsource.DefaultNativeDownloadLimit
	fs.Func("max-bytes", "", func(raw string) error {
		capFlag++
		value, err := strconv.ParseInt(raw, 10, 64)
		if capFlag != 1 || err != nil || strconv.FormatInt(value, 10) != raw ||
			value < 1 || value > davsource.MaxNativeDownloadLimit {
			return errDAVSourceFetchUsage
		}
		maxBytes = value
		return nil
	})
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errDAVSourceFetchUsage
	}
	matchFlag := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "if-match" {
			matchFlag = 1
		}
	})
	if matchFlag == 1 && !davsource.StrongETag(*match) {
		return davsource.ErrInput
	}
	if fs.NFlag() != 5+selection.optionalFlags()+davFolderFlag(fs)+matchFlag+capFlag || *file == "" ||
		!validDestination(*dest) || len(*sum) != 64 || *sum != strings.ToLower(*sum) {
		return errDAVSourceFetchUsage
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	digest, err := hex.DecodeString(*sum)
	if err != nil {
		return davsource.ErrInput
	}
	endpoint, cert, privateLAN, privateIP, err := selection.resolve(errDAVSourceFetchUsage)
	if err != nil {
		return err
	}

	credential, err := selection.credentials(endpoint, cert, privateLAN, privateIP)
	if err != nil {
		return err
	}
	err = publishDAVPrivateFile(ctx, *dest, nil, func(staged io.Writer) error {
		return davsource.FetchNativeFolderWithLimit(ctx, endpoint, segments, *file, cert, credential,
			[32]byte(digest), *match, maxBytes, staged, privateLAN, privateIP)
	})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(output, "dav-source-saved %s\n", *sum); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}

func publishDAVPrivateFile(ctx context.Context, destination string, stillApproved func() bool, write func(io.Writer) error) error {
	dir, name := filepath.Dir(destination), filepath.Base(destination)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errDAVDestinationUnavailable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errDAVDestinationUnavailable
	}
	defer root.Close()
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0700 {
		return errDAVDestinationUnavailable
	}
	var syncDirectory func() error
	if runtime.GOOS == "linux" {
		dirHandle, openErr := root.Open(".")
		if openErr != nil {
			return errDAVDestinationUnavailable
		}
		defer dirHandle.Close()
		pinned, statErr := dirHandle.Stat()
		if statErr != nil || !os.SameFile(actual, pinned) || pinned.Mode().Perm() != 0700 {
			return errDAVDestinationUnavailable
		}
		syncDirectory = dirHandle.Sync
	}
	if _, err = root.Lstat(name); err == nil {
		return errDAVDestinationExists
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errDAVDestinationUnavailable
	}
	tmp := ".happy-dav-" + rand.Text()
	staged, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errDAVDestinationUnavailable
	}
	unpublished := true
	defer func() {
		if unpublished {
			_ = root.Remove(tmp)
		}
	}()
	defer staged.Close()
	err = write(staged)
	if err != nil {
		return err
	}
	if staged.Sync() != nil || staged.Close() != nil || ctx.Err() != nil {
		return errDAVDestinationUnavailable
	}
	if stillApproved != nil && !stillApproved() {
		return davsource.ErrRevisionChanged
	}
	err = commitDAVFetchDestination(root, tmp, name, syncDirectory)
	unpublished = err != nil && !errors.Is(err, errDAVDestinationUncertain)
	if err != nil {
		return err
	}
	return nil
}

type davFetchCommitter interface {
	Link(string, string) error
	Remove(string) error
}

func commitDAVFetchDestination(root davFetchCommitter, staging, name string, syncDirectory func() error) error {
	// A hard link refuses to replace a file that appears after the initial
	// absence check. The staged file already has durable data and mode 0600.
	if err := root.Link(staging, name); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errDAVDestinationExists
		}
		return errDAVDestinationUnavailable
	}
	cleanupErr := root.Remove(staging)
	var syncErr error
	if syncDirectory != nil {
		syncErr = syncDirectory()
	}
	if cleanupErr != nil || syncErr != nil {
		// Publication already crossed the no-overwrite boundary. Do not
		// undo the target name: a caller must inspect its name and digest.
		return errDAVDestinationUncertain
	}
	return nil
}

func validDestination(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Dir(p) != p
}

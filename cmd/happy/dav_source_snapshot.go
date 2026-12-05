package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"happy.local/happy/internal/davsource"
)

const davSourceSnapshotCommand = "dav-source-snapshot"

var errDAVSourceSnapshotUsage = errors.New("dav_source_snapshot_usage")

type davSnapshotReceipt struct {
	State              string `json:"state"`
	SHA256             string `json:"sha256"`
	Files              int    `json:"files"`
	SkippedDirectories int    `json:"skippedDirectories"`
	Bytes              int64  `json:"fileBytes"`
	Directories        *int   `json:"directories,omitempty"`
}

// Native export uses only the explicitly named registered source. Operator
// selection is immutable for this request and rechecked before every effect.
func runDAVSourceSnapshot(parent context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceSnapshotCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	dest := fs.String("output", "", "")
	tree := fs.Bool("tree", false, "")
	if parent == nil || parent.Err() != nil || output == nil || fs.Parse(args) != nil || fs.NArg() != 0 ||
		selection.registeredData == "" || selection.sourceID == "" || selection.listen == "" ||
		fs.NFlag() != 3+selection.optionalFlags()+davFolderFlag(fs)+snapshotBoolFlag(*tree) ||
		!validDestination(*dest) || !strings.HasSuffix(filepath.Base(*dest), ".zip") {
		return errDAVSourceSnapshotUsage
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	endpoint, ca, lan, ip, err := selection.resolve(errDAVSourceSnapshotUsage)
	if err != nil {
		return err
	}
	credential, err := selection.credentials(endpoint, ca, lan, ip)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	live := func() bool {
		e, c, l, i, err := selection.resolve(errDAVSourceSnapshotUsage)
		if err != nil || ctx.Err() != nil || e != endpoint || l != lan || i != ip || !bytes.Equal(c.Raw, ca.Raw) {
			return false
		}
		next, err := selection.credentials(e, c, l, i)
		return err == nil && (credential == nil && next == nil || credential.Matches(next)) && ctx.Err() == nil
	}
	check := func() error {
		if !live() {
			return davsource.ErrRevisionChanged
		}
		return nil
	}
	path := func(nested []string) []string { return append(slices.Clone(segments), nested...) }
	listAt := func(ctx context.Context, nested []string) ([]davsource.Entry, error) {
		return davsource.ListNativeFolderWithETags(ctx, endpoint, path(nested), ca, credential, lan, ip)
	}
	readAt := func(ctx context.Context, nested []string, file davsource.Entry, limit int64, out io.Writer) error {
		return davsource.StageNativeFolderChildVersion(ctx, endpoint, path(nested), file.Name, ca, credential, file.ETag, limit, out, lan, ip)
	}
	archiveHash := sha256.New()
	var count, dirs int
	var total int64
	err = publishDAVPrivateFile(ctx, *dest, live, func(staged io.Writer) error {
		var e error
		w := io.MultiWriter(staged, archiveHash)
		if *tree {
			count, dirs, total, e = davsource.StageTreeSnapshot(ctx, w, selection.sourceID, *folder, check, listAt, readAt)
		} else {
			count, dirs, total, e = davsource.StageSnapshot(ctx, w, selection.sourceID, *folder, check,
				func(ctx context.Context) ([]davsource.Entry, error) { return listAt(ctx, nil) },
				func(ctx context.Context, e davsource.Entry, limit int64, w io.Writer) error {
					return readAt(ctx, nil, e, limit, w)
				})
		}
		return e
	})
	if err != nil {
		return err
	}
	receipt := davSnapshotReceipt{State: "saved", SHA256: hex.EncodeToString(archiveHash.Sum(nil)), Files: count, SkippedDirectories: dirs, Bytes: total}
	if *tree {
		receipt.Directories, receipt.SkippedDirectories = &dirs, 0
	}
	if json.NewEncoder(output).Encode(receipt) != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}

func planDAVSnapshot(entries []davsource.Entry) ([]davsource.Entry, int, error) {
	return davsource.PlanSnapshot(entries)
}

func snapshotBoolFlag(v bool) int {
	if v {
		return 1
	}
	return 0
}

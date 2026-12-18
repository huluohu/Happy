//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFolderEnrollmentRootCheckIsExactAndReadOnly(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "app")
	media := filepath.Join(root, "selected-files")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--data", data, "--media-root", media}
	if err := runFolderEnrollmentRootCheck(args); err != errFolderEnrollmentRootCheck {
		t.Fatalf("missing registration: %v", err)
	}
	if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
		t.Fatal("read-only check changed the empty state directory", err)
	}
	path := filepath.Join(data, "file-folders-enrolled-v1.json")
	raw := []byte(`{"store":"owned-store","owner":"owned-owner","epoch":"owned-epoch","largeMediaProfile":"mounted-media-v1","mediaRoot":"` + media + `"}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runFolderEnrollmentRootCheck(args); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{
		append(append([]string{}, args...), "--extra"),
		{"--media-root", media, "--data", data},
		{"--data", data, "--media-root", filepath.Join(root, "other")},
		{"--data", data, "--media-root", media + "/../selected-files"},
		{"--data", data + "/.", "--media-root", media},
		{"--data", "/", "--media-root", media},
	} {
		if err := runFolderEnrollmentRootCheck(bad); err != errFolderEnrollmentRootCheck {
			t.Fatalf("nonmatching inputs did not produce the single refusal: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := newManagementCustodyProcess(ctx, append([]string{folderEnrollmentRootCheckCommand}, args...)...)
	if out, err := command.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("exact private command did not succeed silently: %v %q", err, out)
	}
	for _, bad := range [][]string{
		{folderEnrollmentRootCheckCommand, "--data", data, "--media-root", filepath.Join(root, "wrong")},
		append([]string{"--healthcheck", folderEnrollmentRootCheckCommand}, args...),
	} {
		command := newManagementCustodyProcess(ctx, bad...)
		if out, err := command.CombinedOutput(); err == nil || string(out) != errFolderEnrollmentRootCheck.Error() {
			t.Fatalf("invalid mode crossed command dispatch or disclosed details: %v %q", err, out)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("read-only check changed the registration", err)
	}
}

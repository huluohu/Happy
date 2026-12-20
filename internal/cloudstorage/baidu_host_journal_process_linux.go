//go:build linux

package cloudstorage

import (
	"context"
	"io"
	"net"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const baiduHostJournalBoundHeader = "journal-bound\n"

// ServeBaiduHostJournalProcess is the local host-side half of the private
// broker. It never initializes, migrates, replaces, or contacts a journal
// through the container. Pins come from the host's original approval.
func ServeBaiduHostJournalProcess(ctx context.Context, input io.ReadCloser, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || baiduVolatileContainerFilesystem() {
		return ErrInvalid
	}
	stop := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer stop()
	defer input.Close()
	raw, err := readBaiduEnrollmentFrame(input)
	if err != nil || ctx.Err() != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return ErrInvalid
	}
	defer clear(raw)
	var in struct {
		Version     int    `json:"version"`
		App         string `json:"app"`
		Folder      string `json:"folder"`
		Directory   string `json:"directory"`
		Identity    string `json:"identity"`
		Fingerprint string `json:"fingerprint"`
	}
	fields := map[string]bool{"version": true, "app": true, "folder": true, "directory": true, "identity": true, "fingerprint": true}
	if jsonbound.DecodeObject(raw, fields, &in) != nil || in.Version != 1 || !providerID.MatchString(in.App) ||
		!ValidBaiduUploadJournalIdentity(in.Identity) || !ValidBaiduUploadJournalIdentity(in.Fingerprint) {
		return ErrInvalid
	}
	if _, err := newBaiduApprovedCatalog(baiduAPIOrigin, in.Folder, "validation", nil); err != nil {
		return ErrInvalid
	}
	fence, err := openBaiduUploadFence(in.Directory, in.Identity, in.Fingerprint)
	if err != nil {
		return err
	}
	f := fence.(*pinnedBaiduFence)
	defer f.root.Close()
	if n, err := io.WriteString(output, baiduHostJournalBoundHeader); n != len(baiduHostJournalBoundHeader) || err != nil {
		return ErrProvider
	}
	server, relay := net.Pipe()
	defer relay.Close()
	go func() {
		_, _ = io.Copy(relay, input)
		_ = relay.Close()
	}()
	go func() {
		_, _ = io.Copy(output, relay)
		_ = relay.Close()
	}()
	serveBaiduHostJournal(ctx, server, in.App, in.Folder, f, func() bool { return ctx.Err() == nil })
	return nil
}

package core

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"happy.local/happy/internal/davsource"
)

// NativeDAVSync keeps the read and write authorities in separate,
// explicitly supplied private directories. It does not switch the active
// Files source or expose credentials to an operator's browser.
type NativeDAVSync struct {
	registry       *NativeDAVRegistry
	reader, writer *NativeDAVCredentialDirectory
}
type NativeDAVSyncSelection struct {
	ConflictBatch      []davsource.SyncConflictNames `json:"conflictBatch,omitempty"`
	PreserveConflict   bool                          `json:"preserveConflict,omitempty"`
	From               string                        `json:"from"`
	To                 string                        `json:"to"`
	SourceFolder       []string                      `json:"sourceFolder"`
	TargetFolder       []string                      `json:"targetFolder"`
	Bidirectional      bool                          `json:"bidirectional,omitempty"`
	Recursive          bool                          `json:"recursive,omitempty"`
	ConflictName       string                        `json:"conflictName,omitempty"`
	ConflictIntoTarget string                        `json:"conflictIntoTarget,omitempty"`
	ConflictIntoSource string                        `json:"conflictIntoSource,omitempty"`
}

func OpenNativeDAVSync(reg *NativeDAVRegistry, data, readPath, writePath string) (*NativeDAVSync, error) {
	if reg == nil || readPath == "" || writePath == "" {
		return nil, davsource.ErrInput
	}
	readActual, err := filepath.EvalSymlinks(readPath)
	if err != nil {
		return nil, davsource.ErrInput
	}
	writeActual, err := filepath.EvalSymlinks(writePath)
	if err != nil {
		return nil, davsource.ErrInput
	}
	readActual, err = filepath.Abs(readActual)
	if err != nil {
		return nil, davsource.ErrInput
	}
	writeActual, err = filepath.Abs(writeActual)
	if err != nil || readActual == writeActual {
		return nil, davsource.ErrInput
	}
	reader, err := OpenNativeDAVCredentialDirectory(readActual, data)
	if err != nil {
		return nil, err
	}
	writer, err := OpenNativeDAVCredentialDirectory(writeActual, data)
	if err != nil {
		return nil, err
	}
	return &NativeDAVSync{registry: reg, reader: reader, writer: writer}, nil
}

// NativeDAVSyncEvidence is held only for one reviewed operation. Never keep
// credentials, file bodies or executable IDs in a readback.
type NativeDAVSyncEvidence struct {
	scope    [32]byte
	accounts [4]davsource.AccountBinding
	files    []davDispatchedFile
	consumed bool
}
type davDispatchedFile struct {
	relative []string
	name     string
	reverse  bool
	size     int
	digest   [32]byte
}

// Bytes and SHA256 describe the staged input, not any unrelated current file.
type NativeDAVSyncCheck struct {
	Name     string `json:"name"`
	ToSource bool   `json:"toSource"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	State    string `json:"state"`
}

type davCount int

func (n *davCount) Write(b []byte) (int, error) { *n += davCount(len(b)); return len(b), nil }

func (s *NativeDAVSync) Run(ctx context.Context, in NativeDAVSyncSelection, digest string, authority func() error) (davsource.SyncPlan, davsource.SyncReceipt, error) {
	return s.run(ctx, in, digest, authority, nil, nil)
}

func (s *NativeDAVSync) RunReviewed(ctx context.Context, in NativeDAVSyncSelection, digest string, authority func() error, evidence *NativeDAVSyncEvidence) (davsource.SyncPlan, davsource.SyncReceipt, error) {
	if evidence == nil {
		return davsource.SyncPlan{}, davsource.SyncReceipt{}, davsource.ErrInput
	}
	return s.run(ctx, in, digest, authority, evidence, nil)
}

func (s *NativeDAVSync) Inspect(ctx context.Context, in NativeDAVSyncSelection, authority func() error, evidence *NativeDAVSyncEvidence) ([]NativeDAVSyncCheck, error) {
	if evidence == nil || !evidence.consumed {
		return nil, davsource.ErrRevisionChanged
	}
	checks := []NativeDAVSyncCheck{}
	_, _, err := s.run(ctx, in, "", authority, evidence, &checks)
	if err != nil {
		return nil, err
	}
	return checks, nil
}

func (s *NativeDAVSync) run(ctx context.Context, in NativeDAVSyncSelection, digest string, authority func() error, evidence *NativeDAVSyncEvidence, inspect *[]NativeDAVSyncCheck) (davsource.SyncPlan, davsource.SyncReceipt, error) {
	var plan davsource.SyncPlan
	var receipt davsource.SyncReceipt
	if ctx == nil || authority == nil || in.From == in.To || in.SourceFolder == nil || in.TargetFolder == nil {
		return plan, receipt, davsource.ErrInput
	}
	names := davsource.SyncConflictNames{Original: in.ConflictName, IntoTarget: in.ConflictIntoTarget, IntoSource: in.ConflictIntoSource}
	batch := in.ConflictBatch != nil
	if in.PreserveConflict {
		if !in.Bidirectional || in.Recursive ||
			(batch && (names != (davsource.SyncConflictNames{}) || !davsource.ValidSyncConflictBatch(in.ConflictBatch))) ||
			(!batch && !names.Valid()) {
			return plan, receipt, davsource.ErrInput
		}
	} else if batch || names != (davsource.SyncConflictNames{}) {
		return plan, receipt, davsource.ErrInput
	}
	if err := authority(); err != nil {
		return plan, receipt, err
	}
	cat, revision, err := s.registry.Catalog()
	if err != nil {
		return plan, receipt, err
	}
	source, ok := cat.Source(in.From)
	target, otherOK := cat.Source(in.To)
	if !ok || !otherOK {
		return plan, receipt, davsource.ErrInput
	}
	fromURL, a := url.Parse(source.Collection)
	toURL, b := url.Parse(target.Collection)
	if a != nil || b != nil || strings.EqualFold(fromURL.Host, toURL.Host) {
		return plan, receipt, davsource.ErrInput
	}
	fromCA, err := x509.ParseCertificate(source.CA)
	if err != nil {
		return plan, receipt, davsource.ErrInput
	}
	toCA, err := x509.ParseCertificate(target.CA)
	if err != nil {
		return plan, receipt, davsource.ErrInput
	}
	if err = davsource.ValidateNativeFolderPath(source.Collection, in.SourceFolder); err != nil {
		return plan, receipt, err
	}
	if err = davsource.ValidateNativeFolderPath(target.Collection, in.TargetFolder); err != nil {
		return plan, receipt, err
	}
	fromCred, err := s.reader.Load(source)
	if err != nil || fromCred == nil {
		return plan, receipt, davsource.ErrAccessDenied
	}
	toCred, err := s.writer.Load(target)
	if err != nil || toCred == nil {
		return plan, receipt, davsource.ErrAccessDenied
	}
	var fromWriter, toReader *davsource.Credentials
	if in.Bidirectional {
		fromWriter, err = s.writer.Load(source)
		if err != nil || fromWriter == nil || fromCred.Matches(fromWriter) {
			return plan, receipt, davsource.ErrAccessDenied
		}
		toReader, err = s.reader.Load(target)
		if err != nil || toReader == nil || toReader.Matches(toCred) {
			return plan, receipt, davsource.ErrAccessDenied
		}
	}
	binding, err := json.Marshal(struct {
		Revision  string
		Selection NativeDAVSyncSelection
	}{hex.EncodeToString(revision[:]), in})
	if err != nil {
		return plan, receipt, davsource.ErrInput
	}

	check := func() error {
		if err := authority(); err != nil {
			return err
		}
		_, current, err := s.registry.Catalog()
		if err != nil || current != revision {
			return davsource.ErrRevisionChanged
		}
		currentRead, err := s.reader.Load(source)
		if err != nil || !fromCred.Matches(currentRead) {
			return davsource.ErrAccessDenied
		}
		currentWrite, err := s.writer.Load(target)
		if err != nil || !toCred.Matches(currentWrite) {
			return davsource.ErrAccessDenied
		}
		if in.Bidirectional {
			otherWrite, err := s.writer.Load(source)
			if err != nil || !fromWriter.Matches(otherWrite) {
				return davsource.ErrAccessDenied
			}
			otherRead, err := s.reader.Load(target)
			if err != nil || !toReader.Matches(otherRead) {
				return davsource.ErrAccessDenied
			}
		}
		return authority()
	}
	if evidence != nil {
		scope := sha256.Sum256(binding)
		accounts := [4]davsource.AccountBinding{fromCred.AccountBinding(), toCred.AccountBinding(), fromWriter.AccountBinding(), toReader.AccountBinding()}
		if inspect == nil && digest == "" {
			*evidence = NativeDAVSyncEvidence{scope: scope, accounts: accounts}
		} else if evidence.scope != scope || evidence.accounts != accounts || evidence.consumed != (inspect != nil) {
			return plan, receipt, davsource.ErrRevisionChanged
		} else if inspect == nil {
			evidence.consumed = true
		}
	}
	destination := func(reverse bool, relative []string) (NativeDAVSelection, []string, *x509.Certificate, *davsource.Credentials) {
		if reverse {
			return source, append(slices.Clone(in.SourceFolder), relative...), fromCA, fromWriter
		}
		return target, append(slices.Clone(in.TargetFolder), relative...), toCA, toCred
	}
	// Read only the exact files attempted by this apply. No listing, fallback
	// by name, plan allocation or write is possible on this branch.
	if inspect != nil {
		if evidence == nil || len(evidence.files) > 32 {
			return plan, receipt, davsource.ErrInput
		}
		remaining := 32 << 20
		for _, file := range evidence.files {
			if err = check(); err != nil {
				return plan, receipt, err
			}
			if file.size > remaining || file.reverse && !in.Bidirectional {
				return plan, receipt, davsource.ErrInput
			}
			remaining -= file.size
			sel, folder, ca, cred := destination(file.reverse, file.relative)
			var count davCount
			readErr := davsource.FetchNativeFolderWithLimit(ctx, sel.Collection, folder, file.name, ca, cred, file.digest, "", max(1, int64(file.size)), &count, sel.PrivateLAN, sel.PrivateIP)
			if err = check(); err != nil {
				return plan, receipt, err
			}
			state := "unresolved"
			switch {
			case readErr == nil && int(count) == file.size:
				state = "bytesMatch"
			case readErr == davsource.ErrChecksum:
				state = "bytesDifferent"
			case readErr == davsource.ErrAccessDenied:
				return plan, receipt, readErr
			}
			name := strings.Join(append(slices.Clone(file.relative), file.name), "/")
			*inspect = append(*inspect, NativeDAVSyncCheck{name, file.reverse, file.size, hex.EncodeToString(file.digest[:]), state})
		}
		return plan, receipt, check()
	}
	create := func(ctx context.Context, reverse bool, relative []string, name string, raw []byte) error {
		sel, folder, ca, cred := destination(reverse, relative)
		expected := sha256.Sum256(raw)
		err := davsource.CreateNativeFileChecked(ctx, sel.Collection, folder, name, ca, cred, raw, expected, check, sel.PrivateLAN, sel.PrivateIP)
		if evidence != nil && evidence.consumed && (err == nil || err == davsource.ErrWriteUnconfirmed) {
			evidence.files = append(evidence.files, davDispatchedFile{slices.Clone(relative), name, reverse, len(raw), expected})
		}
		return err
	}
	bothViews := func(sel NativeDAVSelection, folder []string, ca *x509.Certificate, r, w *davsource.Credentials) func(context.Context) ([]davsource.Entry, error) {
		return func(ctx context.Context) ([]davsource.Entry, error) {
			read, err := davsource.ListNativeFolderWithETags(ctx, sel.Collection, folder, ca, r, sel.PrivateLAN, sel.PrivateIP)
			if err != nil {
				return nil, err
			}
			if err = check(); err != nil {
				return nil, err
			}
			write, err := davsource.ListNativeFolderWithETags(ctx, sel.Collection, folder, ca, w, sel.PrivateLAN, sel.PrivateIP)
			if err != nil {
				return nil, err
			}
			cmp := func(a, b davsource.Entry) int { return strings.Compare(a.Name, b.Name) }
			slices.SortFunc(read, cmp)
			slices.SortFunc(write, cmp)
			if !slices.Equal(read, write) {
				return nil, davsource.ErrRevisionChanged
			}
			return read, nil
		}
	}
	if in.Recursive {
		folder := func(root, relative []string) []string { return append(slices.Clone(root), relative...) }
		ops := davsource.TreeSyncOperations{
			Depth: min(4, 8-max(len(in.SourceFolder), len(in.TargetFolder))), Check: check,
			Source: func(ctx context.Context, p []string) ([]davsource.Entry, error) {
				return davsource.ListNativeFolderWithETags(ctx, source.Collection, folder(in.SourceFolder, p), fromCA, fromCred, source.PrivateLAN, source.PrivateIP)
			},
			Target: func(ctx context.Context, p []string) ([]davsource.Entry, error) {
				return davsource.ListNativeFolderWithETags(ctx, target.Collection, folder(in.TargetFolder, p), toCA, toCred, target.PrivateLAN, target.PrivateIP)
			},
			Fetch: func(ctx context.Context, p []string, e davsource.Entry, limit int64, w io.Writer) error {
				return davsource.StageNativeFolderChildVersion(ctx, source.Collection, folder(in.SourceFolder, p), e.Name, fromCA, fromCred, e.ETag, limit, w, source.PrivateLAN, source.PrivateIP)
			},
			Mkdir: func(ctx context.Context, p []string, name string) error {
				return davsource.MakeNativeCollectionChecked(ctx, target.Collection, folder(in.TargetFolder, p), name, toCA, toCred, check, target.PrivateLAN, target.PrivateIP)
			},
			Create: func(ctx context.Context, p []string, name string, raw []byte) error {
				return create(ctx, false, p, name, raw)
			},
		}
		if in.Bidirectional {
			ops.Source = func(ctx context.Context, p []string) ([]davsource.Entry, error) {
				return bothViews(source, folder(in.SourceFolder, p), fromCA, fromCred, fromWriter)(ctx)
			}
			ops.Target = func(ctx context.Context, p []string) ([]davsource.Entry, error) {
				return bothViews(target, folder(in.TargetFolder, p), toCA, toReader, toCred)(ctx)
			}
			ops.Reverse = &davsource.TreeSyncReverseOperations{
				Fetch: func(ctx context.Context, p []string, e davsource.Entry, limit int64, w io.Writer) error {
					return davsource.StageNativeFolderChildVersion(ctx, target.Collection, folder(in.TargetFolder, p), e.Name, toCA, toReader, e.ETag, limit, w, target.PrivateLAN, target.PrivateIP)
				},
				Mkdir: func(ctx context.Context, p []string, name string) error {
					return davsource.MakeNativeCollectionChecked(ctx, source.Collection, folder(in.SourceFolder, p), name, fromCA, fromWriter, check, source.PrivateLAN, source.PrivateIP)
				},
				Create: func(ctx context.Context, p []string, name string, raw []byte) error {
					return create(ctx, true, p, name, raw)
				},
			}
		}
		return davsource.SyncMissingTree(ctx, string(binding), digest, ops)
	}
	ops := davsource.SyncOperations{
		Check: check,
		Source: func(ctx context.Context) ([]davsource.Entry, error) {
			return davsource.ListNativeFolderWithETags(ctx, source.Collection, in.SourceFolder, fromCA, fromCred, source.PrivateLAN, source.PrivateIP)
		},
		Target: func(ctx context.Context) ([]davsource.Entry, error) {
			return davsource.ListNativeFolderWithETags(ctx, target.Collection, in.TargetFolder, toCA, toCred, target.PrivateLAN, target.PrivateIP)
		},
		Fetch: func(ctx context.Context, e davsource.Entry, limit int64, w io.Writer) error {
			return davsource.StageNativeFolderChildVersion(ctx, source.Collection, in.SourceFolder, e.Name, fromCA, fromCred, e.ETag, limit, w, source.PrivateLAN, source.PrivateIP)
		},
		Create: func(ctx context.Context, name string, raw []byte) error {
			return create(ctx, false, nil, name, raw)
		},
	}
	if in.Bidirectional {

		ops.Source = bothViews(source, in.SourceFolder, fromCA, fromCred, fromWriter)
		ops.Target = bothViews(target, in.TargetFolder, toCA, toReader, toCred)
		ops.Reverse = &davsource.SyncReverseOperations{
			Fetch: func(ctx context.Context, e davsource.Entry, limit int64, w io.Writer) error {
				return davsource.StageNativeFolderChildVersion(ctx, target.Collection, in.TargetFolder, e.Name, toCA, toReader, e.ETag, limit, w, target.PrivateLAN, target.PrivateIP)
			},
			Create: func(ctx context.Context, name string, raw []byte) error {
				return create(ctx, true, nil, name, raw)
			},
		}
	}
	if batch {
		return davsource.PreserveSyncConflictBatch(ctx, string(binding), digest, in.ConflictBatch, ops)
	}
	if in.PreserveConflict {
		return davsource.PreserveSyncConflict(ctx, string(binding), digest, names, ops)
	}
	return davsource.SyncMissing(ctx, string(binding), digest, ops)
}

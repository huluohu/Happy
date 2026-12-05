package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davSourceListCommand = "dav-source-list"

var errDAVSourceListUsage = errors.New("dav_source_usage")

func runDAVSourceList(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceListCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	withETag := fs.Bool("with-etag", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errDAVSourceListUsage
	}
	versionFlag := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "with-etag" {
			versionFlag = 1
		}
	})
	if fs.NFlag() != 2+selection.optionalFlags()+davFolderFlag(fs)+versionFlag {
		return errDAVSourceListUsage
	}
	endpoint, cert, privateLAN, privateIP, err := selection.resolve(errDAVSourceListUsage)
	if err != nil {
		return err
	}
	credential, err := selection.credentials(endpoint, cert, privateLAN, privateIP)
	if err != nil {
		return err
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	list := davsource.ListNativeFolder
	if *withETag {
		list = davsource.ListNativeFolderWithETags
	}
	entries, err := list(ctx, endpoint, segments, cert, credential, privateLAN, privateIP)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(output).Encode(entries); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}

func loadDAVSourceCA(path string) (*x509.Certificate, error) {
	const maxCA = 32 << 10
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxCA {
		return nil, davsource.ErrInput
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, davsource.ErrInput
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > maxCA {
		return nil, davsource.ErrInput
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCA+1))
	if err != nil || len(data) > maxCA || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, davsource.ErrInput
	}
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, davsource.ErrInput
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, davsource.ErrInput
	}
	return cert, nil
}

// davSourceCLISelection retains explicit single-operation inputs while also
// letting CLI consumers reuse the native Files selection without PEM copies.
type davSourceCLISelection struct {
	collection, caPath, registeredData, listen, credentialPath, credentialDir string
	sourceID                                                                  string
}

func (s *davSourceCLISelection) bind(fs *flag.FlagSet) {
	fs.StringVar(&s.collection, "collection", "", "")
	fs.StringVar(&s.caPath, "ca", "", "")
	fs.StringVar(&s.registeredData, "registered-data", "", "")
	fs.StringVar(&s.listen, "listen", "", "")
	fs.StringVar(&s.credentialPath, "credential", "", "")
	fs.StringVar(&s.credentialDir, "credential-dir", "", "")
	fs.Func("source-id", "", func(value string) error {
		suffix, ok := strings.CutPrefix(value, "dav-")
		if !ok || s.sourceID != "" || len(suffix) != 32 || suffix != strings.ToLower(suffix) {
			return davsource.ErrInput
		}
		if _, e := hex.DecodeString(suffix); e != nil {
			return davsource.ErrInput
		}
		s.sourceID = value
		return nil
	})
}

func (s davSourceCLISelection) resolve(usage error) (string, *x509.Certificate, bool, string, error) {
	if s.credentialDir != "" && (s.credentialPath != "" || s.registeredData == "") {
		return "", nil, false, "", usage
	}
	if s.registeredData != "" && s.listen != "" && s.collection == "" && s.caPath == "" {
		port, err := davNativeManagementPort(s.listen)
		if err != nil {
			return "", nil, false, "", err
		}
		return readRegisteredDAVSelection(s.registeredData, port, s.sourceID)
	}
	if s.collection != "" && s.caPath != "" && s.registeredData == "" && s.listen == "" && s.sourceID == "" {
		cert, err := loadDAVSourceCA(s.caPath)
		return s.collection, cert, false, "", err
	}
	return "", nil, false, "", usage
}

func (s davSourceCLISelection) optionalFlags() int {
	count := 0
	if s.credentialPath != "" {
		count++
	}
	if s.credentialDir != "" {
		count++
	}
	if s.sourceID != "" {
		count++
	}
	return count
}

func (s davSourceCLISelection) credentials(endpoint string, cert *x509.Certificate, privateLAN bool, privateIP string) (*davsource.Credentials, error) {
	if s.credentialDir != "" {
		dir, e := core.OpenNativeDAVCredentialDirectory(s.credentialDir, s.registeredData)
		if e != nil {
			return nil, e
		}
		return dir.Load(core.NativeDAVSelection{Version: 1, Collection: endpoint, CA: cert.Raw, PrivateLAN: privateLAN, PrivateIP: privateIP})
	}
	if s.credentialPath == "" {
		return nil, nil
	}
	return core.LoadNativeDAVSourceCredentials(s.credentialPath, s.registeredData, endpoint, cert, privateLAN, privateIP)
}

func davFolderFlag(fs *flag.FlagSet) int {
	seen := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "folder" {
			seen = 1
		}
	})
	return seen
}

func davFolderSegments(fs *flag.FlagSet, raw string) ([]string, error) {
	if davFolderFlag(fs) == 0 {
		return nil, nil
	}
	if raw == "" || len(raw) > 2048 {
		return nil, davsource.ErrInput
	}
	return strings.Split(raw, "/"), nil
}

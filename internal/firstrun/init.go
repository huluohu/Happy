package firstrun

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/managementorigin"
)

// privateLibraryName is the folder library the service creates inside the
// user-files directory once its owner enrolled it.
const privateLibraryName = "private-files-v1"

// firstRunFiles are the private files a fresh application directory starts with.
var firstRunFiles = []string{"management-tls.json", "management-ca.pem", "password-policy.json", TicketName}

var (
	errInitPathsInvalid    = errors.New("container_init_paths_invalid")
	errInitSameDirectory   = errors.New("container_init_same_directory")
	errInitStorageNotEmpty = errors.New("container_init_storage_not_empty")
	errInitStorageForeign  = errors.New("container_init_storage_foreign")
	errInitAppForeign      = errors.New("container_init_application_foreign")
)

type InitOptions struct {
	// App is the application directory (/var/lib/happy); Storage is the
	// separate user-files directory (/var/lib/happy-storage).
	App, Storage string
	// Origin is the management origin the generated certificate must match.
	Origin string
	// UID and GID identify the unprivileged service account that owns both directories.
	UID, GID int
}

// Result reports what one init pass did.
type Result struct {
	// FirstRun is true when the application directory was empty and received fresh material.
	FirstRun bool
	// Created counts the files written into the application directory.
	Created int
}

// Init prepares a container deployment and is safe to repeat: existing files
// keep their bytes and only ownership and modes are repaired. It refuses to
// touch a user-files directory that holds anything but an empty tree or this
// product's own library, so a wrong disk can never be adopted.
func Init(o InitOptions) (Result, error) {
	if !separatePath(o.App) || !separatePath(o.Storage) || o.UID < 0 || o.GID < 0 {
		return Result{}, errInitPathsInvalid
	}
	if _, e := managementorigin.Parse(o.Origin); e != nil {
		return Result{}, errOriginInvalid
	}
	app, appErr := os.Lstat(o.App)
	storage, storageErr := os.Lstat(o.Storage)
	if appErr != nil || storageErr != nil || !app.IsDir() || app.Mode()&os.ModeSymlink != 0 || !storage.IsDir() || storage.Mode()&os.ModeSymlink != 0 {
		return Result{}, errInitPathsInvalid
	}
	// The two directories must be different trees, not only different names.
	if os.SameFile(app, storage) || nested(o.App, o.Storage) || nested(o.Storage, o.App) {
		return Result{}, errInitSameDirectory
	}
	if e := prepareStorage(o); e != nil {
		return Result{}, e
	}
	return prepareApplication(o)
}

func prepareStorage(o InitOptions) error {
	names, e := directoryNames(o.Storage)
	if e != nil {
		return e
	}
	for _, name := range names {
		switch name {
		case privateLibraryName:
		case "state.json", "state.json.identity-required", "management-tls.json", "management-ca.pem", "password-policy.json", TicketName:
			// The application disk was mounted where user files belong.
			return errInitStorageForeign
		default:
			return errInitStorageNotEmpty
		}
	}
	return own(o.Storage, o.UID, o.GID, 0700)
}

func prepareApplication(o InitOptions) (Result, error) {
	names, e := directoryNames(o.App)
	if e != nil {
		return Result{}, e
	}
	if len(names) == 0 {
		return createFirstRun(o)
	}
	for _, name := range names {
		if name == privateLibraryName {
			// The user-files disk was mounted where application state belongs.
			return Result{}, errInitAppForeign
		}
	}
	// Check every known file before changing any, so a broken layout is
	// never half-repaired.
	known := map[string]bool{}
	for _, name := range firstRunFiles {
		known[name] = true
	}
	for _, name := range names {
		if !known[name] {
			continue
		}
		info, e := os.Lstat(filepath.Join(o.App, name))
		if e != nil || !info.Mode().IsRegular() {
			return Result{}, errInitPathsInvalid
		}
	}
	for _, name := range firstRunFiles {
		path := filepath.Join(o.App, name)
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			continue
		}
		if e = own(path, o.UID, o.GID, 0600); e != nil {
			return Result{}, errInitPathsInvalid
		}
	}
	if e = own(o.App, o.UID, o.GID, 0700); e != nil {
		return Result{}, errInitPathsInvalid
	}
	return Result{}, nil
}

func createFirstRun(o InitOptions) (Result, error) {
	bundle, authority, e := GenerateManagementTLS(o.Origin, time.Now())
	if e != nil {
		return Result{}, e
	}
	policy, e := identity.BuiltinPolicyDocument()
	if e != nil {
		return Result{}, e
	}
	code, e := NewCode()
	if e != nil {
		return Result{}, e
	}
	root, e := os.OpenRoot(o.App)
	if e != nil {
		return Result{}, errInitPathsInvalid
	}
	defer root.Close()
	files := []struct{ name, content string }{
		{"management-tls.json", string(bundle)},
		{"management-ca.pem", string(authority)},
		{"password-policy.json", string(policy)},
		{TicketName, code + "\n"},
	}
	for _, f := range files {
		if e = writeNewPrivateFile(root, f.name, f.content); e != nil {
			return Result{}, errInitPathsInvalid
		}
		if e = own(filepath.Join(o.App, f.name), o.UID, o.GID, 0600); e != nil {
			return Result{}, errInitPathsInvalid
		}
	}
	if e = own(o.App, o.UID, o.GID, 0700); e != nil {
		return Result{}, errInitPathsInvalid
	}
	return Result{FirstRun: true, Created: len(files)}, nil
}

func writeNewPrivateFile(root *os.Root, name, content string) error {
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.WriteString(content); e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	return e
}

func directoryNames(directory string) ([]string, error) {
	f, e := os.Open(directory)
	if e != nil {
		return nil, errInitPathsInvalid
	}
	names, e := f.ReadDir(-1)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return nil, errInitPathsInvalid
	}
	list := make([]string, 0, len(names))
	for _, entry := range names {
		list = append(list, entry.Name())
	}
	return list, nil
}

func separatePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func nested(parent, child string) bool {
	return strings.HasPrefix(child, parent+string(os.PathSeparator))
}

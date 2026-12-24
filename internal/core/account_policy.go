package core

import (
	"crypto/x509"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/localai"
	"happy.local/happy/internal/oidcauth"
	"io"
	"os"
	"path/filepath"
)

// OpenOptions is trusted startup configuration, never a tool/HTTP payload.
// A policy is immutable for the process lifetime; changing it requires restart,
// which invalidates every RAM session and pending sealed approval.
type OpenOptions struct {
	// LocalAI is trusted native custody; caller closes on failed Open.
	LocalAI *localai.Runner
	// DockerManager is explicit operator custody, never discovered from HTTP/env.
	// Ownership transfers on configuration; caller closes it if Open fails.
	DockerManager *dockermanager.Manager
	// OIDCCredentials is a trusted protected-secret resolver, never HTTP/config data.
	OIDCCredentials oidcauth.CredentialResolver
	// OIDCTrustRoots is trusted startup TLS policy; nil uses system roots. Never an HTTP field.
	OIDCTrustRoots *x509.CertPool
	// Deployment guards are immutable trusted CLI settings, never API data.
	PrivateNetworkBlocked bool
	ManagementNetwork     string
	// ManagementPort is immutable trusted startup configuration, not an API field.
	ManagementPort int
	ManagementHost string
	PasswordPolicy *identity.PasswordPolicy
	// StartupCheck is trusted in-process admission before migration, state
	// rewrite or listener restoration. Never populated from HTTP/tool input.
	StartupCheck func(authenticationMode string) error
	// SetupMediaRoot is the user-files directory a container deployment mounts
	// beside the application. The first owner's setup enrolls it as their
	// folder library; an absent directory means nothing is mounted.
	SetupMediaRoot string
}

func LoadAccountPolicy(path string) (*identity.PasswordPolicy, error) {
	invalid := func() (*identity.PasswordPolicy, error) { return nil, fail("password_policy_unavailable") }
	directory, e := filepath.Abs(filepath.Dir(path))
	if e != nil {
		return invalid()
	}
	info, e := os.Lstat(directory)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return invalid()
	}
	root, e := plainRoot(directory)
	if e != nil {
		return invalid()
	}
	defer root.Close()
	file, e := siteOpen(root, filepath.Base(path))
	if e != nil {
		return invalid()
	}
	defer file.Close()
	actual, e := file.Stat()
	if e != nil || !actual.Mode().IsRegular() || actual.Mode().Perm()&0077 != 0 || !singleLink(actual) || actual.Size() > 4<<20 {
		return invalid()
	}
	raw, e := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if e != nil || len(raw) > 4<<20 {
		return invalid()
	}
	defer clear(raw)
	return identity.ParsePasswordPolicy(raw)
}

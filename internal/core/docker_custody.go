package core

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/dockermanager"
	"path/filepath"
	"strings"
)

// OpenDockerManager snapshots explicit owner-private operator inputs. It does
// not connect to a daemon, search default Docker paths/env or share HTTP custody.
func OpenDockerManager(inputPath string) (*dockermanager.Manager, error) {
	if !filepath.IsAbs(inputPath) || filepath.Clean(inputPath) != inputPath {
		return nil, fail("docker_unavailable")
	}
	raw, e := readLocalPrivateInput(inputPath, 64<<10)
	if e != nil {
		return nil, fail("docker_unavailable")
	}
	defer clear(raw)
	keys := []string{"config", "caFile", "clientCertFile", "clientKeyFile"}
	fields, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return nil, fail("docker_invalid")
	}
	var in struct {
		Config         json.RawMessage `json:"config"`
		CAFile         string          `json:"caFile"`
		ClientCertFile string          `json:"clientCertFile"`
		ClientKeyFile  string          `json:"clientKeyFile"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return nil, fail("docker_invalid")
	}
	c, e := dockermanager.ParseConfig(fields["config"])
	if e != nil {
		return nil, fail("docker_invalid")
	}
	var values [][]byte
	defer func() {
		for _, b := range values {
			clear(b)
		}
	}()
	for _, p := range []string{in.CAFile, in.ClientCertFile, in.ClientKeyFile} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 4096 || strings.ContainsAny(p, "\r\n\x00") {
			return nil, fail("docker_invalid")
		}
		b, e := readLocalPrivateInput(p, 64<<10)
		if e != nil {
			return nil, fail("docker_unavailable")
		}
		values = append(values, b)
	}
	pool := x509.NewCertPool()
	rest := values[0]
	count := 0
	for len(strings.TrimSpace(string(rest))) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fail("docker_invalid")
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA {
			return nil, fail("docker_invalid")
		}
		pool.AddCert(cert)
		rest = tail
		count++
	}
	if count == 0 {
		return nil, fail("docker_invalid")
	}
	cert, e := tls.X509KeyPair(values[1], values[2])
	if e != nil {
		return nil, fail("docker_invalid")
	}
	return dockermanager.Open(c, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: c.ServerName, MinVersion: tls.VersionTLS12})
}

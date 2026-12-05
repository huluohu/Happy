package main

import (
	"errors"
	"flag"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

type cloudflareDNSPathFlag struct {
	value string
	count int
}

func (f *cloudflareDNSPathFlag) String() string     { return "" }
func (f *cloudflareDNSPathFlag) Set(s string) error { f.value = s; f.count++; return nil }
func cloudflareDNSRequested(args []string) bool {
	for _, s := range args {
		if s == "-ddns-cloudflare-input" || s == "--ddns-cloudflare-input" || strings.HasPrefix(s, "-ddns-cloudflare-input=") || strings.HasPrefix(s, "--ddns-cloudflare-input=") {
			return true
		}
	}
	return false
}
func admitCloudflareDNS(fs *flag.FlagSet, input *cloudflareDNSPathFlag, listen string, requested bool) (bool, error) {
	if !requested && input.count == 0 {
		return false, nil
	}
	bad := input.count != 1 || fs.NArg() != 0 || input.value == "" || len(input.value) > 4096 || !filepath.IsAbs(input.value) || filepath.Clean(input.value) != input.value || strings.ContainsAny(input.value, "\x00\r\n")
	host, port, e := net.SplitHostPort(listen)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || host != "127.0.0.1" || n < 1024 || n > 65535 || strconv.Itoa(n) != port {
		bad = true
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "healthcheck", "management-ca", "identity-action", "identity-input", "recovery-inspect", "acme-prepare-input", "mcp-stdio", "mcp-credential-file", "mcp-credential-fd", "container-bind", "container-management-network", "management-origin", "management-tls-input":
			bad = true
		}
	})
	if bad {
		return false, errors.New("cloudflare_dns_startup_conflict")
	}
	return true, nil
}

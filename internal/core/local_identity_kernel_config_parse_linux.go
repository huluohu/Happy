//go:build linux

package core

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const linuxKernelConfigCompressedLimit = 256 << 10
const linuxKernelConfigDecompressedLimit = 2 << 20
const linuxKernelConfigLineLimit = 64 << 10

// This proof is deliberately private, ephemeral, and contains no configuration
// text or public diagnostic payload. Missing/unknown is never disabled.
type linuxTmpfsACLProof struct{ TmpfsACLAbsent bool }

var linuxKernelConfigAssignment = regexp.MustCompile(`^(CONFIG_[A-Za-z0-9_]+)=(y|m|n|-?[0-9]+|0x[0-9a-fA-F]+|"(?:[^"\\]|\\.)*")$`)
var linuxKernelConfigUnset = regexp.MustCompile(`^# (CONFIG_[A-Za-z0-9_]+) is not set$`)

func parseLinuxTmpfsACLProof(r io.Reader) (linuxTmpfsACLProof, error) {
	return linuxKernelConfigParseMemo.parse(r, parseLinuxTmpfsACLProofBytes)
}

func parseLinuxTmpfsACLProofBytes(compressed []byte) (linuxTmpfsACLProof, error) {
	deny := func(reason string) (linuxTmpfsACLProof, error) { return linuxTmpfsACLProof{}, errors.New(reason) }
	// bytes.Reader implements io.ByteReader: gzip cannot read past the member
	// boundary invisibly. Multistream(false) plus Len rejects all trailing data.
	source := bytes.NewReader(compressed)
	z, e := gzip.NewReader(source)
	if e != nil {
		return deny("kernel_config_gzip_header")
	}
	z.Multistream(false)
	raw, e := io.ReadAll(io.LimitReader(z, linuxKernelConfigDecompressedLimit+1))
	ce := z.Close()
	if e != nil || ce != nil {
		return deny("kernel_config_gzip_integrity")
	}
	if len(raw) > linuxKernelConfigDecompressedLimit {
		return deny("kernel_config_decompressed_limit")
	}
	if source.Len() != 0 {
		return deny("kernel_config_gzip_trailing")
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || !utf8.Valid(raw) {
		return deny("kernel_config_incomplete")
	}
	for _, b := range raw {
		if b == 0 || b == '\r' || b < 32 && b != '\n' && b != '\t' {
			return deny("kernel_config_control")
		}
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		if len(line) > linuxKernelConfigLineLimit {
			return deny("kernel_config_line_limit")
		}
		if line == "" {
			continue
		}
		var key, value string
		if m := linuxKernelConfigAssignment.FindStringSubmatch(line); m != nil {
			key, value = m[1], m[2]
		} else if m := linuxKernelConfigUnset.FindStringSubmatch(line); m != nil {
			key, value = m[1], "explicit_not_set"
		} else {
			if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# CONFIG_") {
				continue
			}
			return deny("kernel_config_malformed")
		}
		if _, exists := values[key]; exists {
			return deny("kernel_config_duplicate")
		}
		values[key] = value
	}
	for _, key := range []string{"CONFIG_IKCONFIG", "CONFIG_IKCONFIG_PROC", "CONFIG_TMPFS", "CONFIG_TMPFS_XATTR"} {
		if values[key] != "y" {
			return deny("kernel_config_builtin_required")
		}
	}
	if values["CONFIG_TMPFS_POSIX_ACL"] != "explicit_not_set" {
		return deny("kernel_config_acl_not_proven_absent")
	}
	return linuxTmpfsACLProof{TmpfsACLAbsent: true}, nil
}

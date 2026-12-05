//go:build linux

package core

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"testing"
)

const linuxProofConfig = "CONFIG_IKCONFIG=y\nCONFIG_IKCONFIG_PROC=y\nCONFIG_TMPFS=y\nCONFIG_TMPFS_XATTR=y\n# CONFIG_TMPFS_POSIX_ACL is not set\n"

func linuxProofGzip(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, e := w.Write([]byte(s)); e != nil {
		panic(e)
	}
	if e := w.Close(); e != nil {
		panic(e)
	}
	return b.Bytes()
}
func TestLinuxKernelConfigParserAcceptsOnlyExplicitBuiltinProof(t *testing.T) {
	for _, v := range []string{linuxProofConfig, "# Linux configuration\n\n" + linuxProofConfig + "CONFIG_OTHER=m\nCONFIG_NEG=-1\nCONFIG_HEX=0x80\nCONFIG_STRING=\"hello world\"\n"} {
		p, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(v)))
		if e != nil || !p.TmpfsACLAbsent {
			t.Fatalf("valid explicit proof denied: %+v %v", p, e)
		}
	}
}
func TestLinuxKernelConfigParserRejectsUnsafeConfigurations(t *testing.T) {
	cases := map[string]string{"empty": "", "missing": strings.ReplaceAll(linuxProofConfig, "CONFIG_TMPFS=y\n", ""), "enabled": strings.ReplaceAll(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", "CONFIG_TMPFS_POSIX_ACL=y"), "module": strings.ReplaceAll(linuxProofConfig, "CONFIG_IKCONFIG=y", "CONFIG_IKCONFIG=m"), "not-explicit": strings.ReplaceAll(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", "CONFIG_TMPFS_POSIX_ACL=n"), "unknown": strings.ReplaceAll(linuxProofConfig, "CONFIG_TMPFS=y", "CONFIG_TMPFS=unknown"), "missing-newline": strings.TrimSuffix(linuxProofConfig, "\n"), "duplicate": linuxProofConfig + "CONFIG_TMPFS=y\n", "conflict": linuxProofConfig + "CONFIG_TMPFS_POSIX_ACL=y\n", "comment-lookalike": strings.ReplaceAll(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", "# CONFIG_TMPFS_POSIX_ACL is not set extra"), "malformed": linuxProofConfig + "CONFIG_BROKEN\n", "crlf": strings.ReplaceAll(linuxProofConfig, "\n", "\r\n"), "nul": linuxProofConfig + "# \x00\n", "duplicate-other": linuxProofConfig + "CONFIG_OTHER=y\nCONFIG_OTHER=y\n", "malformed-quote": linuxProofConfig + "CONFIG_NAME=\"bad\n", "whitespace-symbol": strings.ReplaceAll(linuxProofConfig, "CONFIG_TMPFS=y", " CONFIG_TMPFS=y"), "long-line": linuxProofConfig + "# " + strings.Repeat("x", 65537) + "\n", "decompressed-oversize": linuxProofConfig + strings.Repeat("# padding padding padding\n", 100000)}
	for n, v := range cases {
		t.Run(n, func(t *testing.T) {
			p, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(v)))
			if e == nil || p.TmpfsACLAbsent {
				t.Fatalf("unsafe proof accepted %+v", p)
			}
		})
	}
}
func TestLinuxKernelConfigParserRejectsBadGzip(t *testing.T) {
	valid := linuxProofGzip(linuxProofConfig)
	crc := append([]byte(nil), valid...)
	crc[len(crc)-8] ^= 1
	cases := map[string][]byte{"notgzip": []byte(linuxProofConfig), "truncated-header": valid[:7], "truncated-trailer": valid[:len(valid)-1], "crc": crc, "trailing": append(append([]byte(nil), valid...), 0), "concatenated": append(append([]byte(nil), valid...), valid...), "compressed-oversize": append(append([]byte(nil), valid...), make([]byte, 262145)...)}
	for n, b := range cases {
		t.Run(n, func(t *testing.T) {
			p, e := parseLinuxTmpfsACLProof(bytes.NewReader(b))
			if e == nil || p.TmpfsACLAbsent {
				t.Fatalf("bad gzip accepted %+v", p)
			}
		})
	}
}

type linuxProofBoundedSource struct{ count int }

func (b *linuxProofBoundedSource) Read(p []byte) (int, error) {
	b.count += len(p)
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}
func TestLinuxKernelConfigCompressedReadBound(t *testing.T) {
	b := &linuxProofBoundedSource{}
	_, e := parseLinuxTmpfsACLProof(b)
	if e == nil || b.count > 262145 {
		t.Fatalf("unbounded read %d %v", b.count, e)
	}
}

type linuxProofFailingReader struct{}

func (linuxProofFailingReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("synthetic read failure")
}
func TestLinuxKernelConfigReadErrorDenied(t *testing.T) {
	p, e := parseLinuxTmpfsACLProof(io.MultiReader(bytes.NewReader(linuxProofGzip(linuxProofConfig)), linuxProofFailingReader{}))
	if e == nil || p.TmpfsACLAbsent {
		t.Fatal("read failure accepted")
	}
}
func TestLinuxKernelConfigLowercaseSymbols(t *testing.T) {
	if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(linuxProofConfig + "# CONFIG_SCSI_DC395x is not set\n"))); e != nil {
		t.Fatal(e)
	}
}
func TestLinuxKernelConfigCriticalSymbols(t *testing.T) {
	for _, key := range []string{"CONFIG_IKCONFIG", "CONFIG_IKCONFIG_PROC", "CONFIG_TMPFS", "CONFIG_TMPFS_XATTR"} {
		for _, value := range []string{"m", "n", "unknown", "Y", "\"y\""} {
			t.Run(key+"-"+value, func(t *testing.T) {
				v := strings.Replace(linuxProofConfig, key+"=y", key+"="+value, 1)
				if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(v))); e == nil {
					t.Fatal("nonbuiltin accepted")
				}
			})
		}
		t.Run(key+"-missing", func(t *testing.T) {
			v := strings.Replace(linuxProofConfig, key+"=y\n", "", 1)
			if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(v))); e == nil {
				t.Fatal("missing accepted")
			}
		})
		t.Run(key+"-duplicate", func(t *testing.T) {
			if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(linuxProofConfig + key + "=y\n"))); e == nil {
				t.Fatal("duplicate accepted")
			}
		})
	}
	for _, v := range []string{"CONFIG_TMPFS_POSIX_ACL=m", "CONFIG_TMPFS_POSIX_ACL=unknown", "# config_TMPFS_POSIX_ACL is not set", "# CONFIG_TMPFS_POSIX_ACL is not set\n# CONFIG_TMPFS_POSIX_ACL is not set"} {
		t.Run(v, func(t *testing.T) {
			raw := strings.Replace(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", v, 1)
			if _, e := parseLinuxTmpfsACLProof(bytes.NewReader(linuxProofGzip(raw))); e == nil {
				t.Fatal("unsafe ACL proof accepted")
			}
		})
	}
}

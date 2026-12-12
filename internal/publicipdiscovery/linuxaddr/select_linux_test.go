package linuxaddr

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
	discovery "happy.local/happy/internal/publicipdiscovery"
)

const stable = "2606:4700:4700::1111"
const other = "2606:4700:4700::2222"

func word(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

func attr(kind uint16, body []byte) []byte {
	n := 4 + len(body)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(n))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], body)
	return b
}

func address(kind uint16, ip string) []byte { return attr(kind, netip.MustParseAddr(ip).AsSlice()) }
func flags(n uint32) []byte                 { return attr(unix.IFA_FLAGS, word(n)) }
func lifetime(preferred, valid uint32) []byte {
	b := append(word(preferred), word(valid)...)
	return attr(unix.IFA_CACHEINFO, append(b, make([]byte, 8)...))
}
func rawMsg(index uint32, af, legacy byte, attrs ...[]byte) []byte {
	b := append([]byte{af, 0, legacy, unix.RT_SCOPE_UNIVERSE}, word(index)...)
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}
func msg(index uint32, af, legacy byte, attrs ...[]byte) []byte {
	return rawMsg(index, af, legacy, append(attrs, lifetime(60, 90))...)
}
func v6(ip string, legacy byte, attrs ...[]byte) []byte {
	return msg(7, unix.AF_INET6, legacy, append([][]byte{address(unix.IFA_ADDRESS, ip)}, attrs...)...)
}
func TestRotatingAndStable(t *testing.T) {
	const stableFlags = unix.IFA_F_STABLE_PRIVACY | unix.IFA_F_MANAGETEMPADDR
	good := v6(stable, unix.IFA_F_TEMPORARY, flags(stableFlags), attr(11, []byte{1}))
	first := v6(other, 0, flags(unix.IFA_F_TEMPORARY))
	second := v6("2606:4700:4700::3333", unix.IFA_F_TEMPORARY)
	elsewhere := msg(8, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other))
	v4 := msg(7, unix.AF_INET, 0, address(unix.IFA_LOCAL, "8.8.8.8"))
	for _, snapshot := range [][][]byte{{first, good, elsewhere, v4}, {good, second}, {second, first, good}, {v6(stable, 0, flags(0))}} {
		got, err := Select(7, discovery.IPv6, snapshot)
		if err != nil || got.Address.String() != stable || got.IfIndex != 7 || got.Family != discovery.IPv6 {
			t.Fatalf("%+v %v", got, err)
		}
	}
	got, err := Select(7, discovery.IPv6, [][]byte{good})
	if err != nil || got.Flags != stableFlags {
		t.Fatal(got, err)
	}
}
func TestLocalNotPeer(t *testing.T) {
	for _, tc := range []struct {
		family discovery.Family
		row    []byte
		want   string
	}{
		{discovery.IPv4, msg(7, unix.AF_INET, unix.IFA_F_SECONDARY, address(unix.IFA_LOCAL, "8.8.4.4"), address(unix.IFA_ADDRESS, "1.1.1.1")), "8.8.4.4"},
		{discovery.IPv4, msg(7, unix.AF_INET, 0, address(unix.IFA_ADDRESS, "1.1.1.1"), flags(unix.IFA_F_SECONDARY), address(unix.IFA_LOCAL, "8.8.8.8")), "8.8.8.8"},
		{discovery.IPv6, v6(other, 0, address(unix.IFA_LOCAL, stable)), stable},
		{discovery.IPv6, rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, stable), lifetime(^uint32(0), ^uint32(0))), stable},
		{discovery.IPv6, v6(stable, unix.IFA_F_TENTATIVE, flags(0)), stable},
	} {
		got, err := Select(7, tc.family, [][]byte{tc.row})
		if err != nil || got.Address.String() != tc.want {
			t.Fatalf("%+v %v", got, err)
		}
	}
}
func TestMissingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family discovery.Family
		row    []byte
	}{
		{"IPv4 peer only", discovery.IPv4, msg(7, unix.AF_INET, 0, address(unix.IFA_ADDRESS, "8.8.8.8"))},
		{"IPv4 no cache", discovery.IPv4, rawMsg(7, unix.AF_INET, 0, address(unix.IFA_LOCAL, "8.8.8.8"))},
		{"IPv6 no cache", discovery.IPv6, rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, stable))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := Select(7, tc.family, [][]byte{tc.row}); err != discovery.ErrInvalid || got != (Candidate{}) {
				t.Fatal(got, err)
			}
		})
	}
}
func TestNoGuess(t *testing.T) {
	good := v6(stable, 0)
	scope := v6(other, 0)
	scope[3] = unix.RT_SCOPE_LINK
	for _, tc := range []struct {
		name   string
		index  uint32
		family discovery.Family
		rows   [][]byte
	}{
		{"unknown index", 0, discovery.IPv6, [][]byte{good}},
		{"no match", 8, discovery.IPv6, [][]byte{good}},
		{"no family", 7, "", [][]byte{good}},
		{"no candidates", 7, discovery.IPv6, nil},
		{"two stable", 7, discovery.IPv6, [][]byte{good, v6(other, 0)}},
		{"two secondary", 7, discovery.IPv4, [][]byte{msg(7, unix.AF_INET, 1, address(unix.IFA_LOCAL, "8.8.8.8")), msg(7, unix.AF_INET, 1, address(unix.IFA_LOCAL, "8.8.4.4"))}},
		{"duplicate", 7, discovery.IPv6, [][]byte{good, good}},
		{"conflicting", 7, discovery.IPv6, [][]byte{good, v6(stable, unix.IFA_F_TEMPORARY)}},
		{"do not use peer", 7, discovery.IPv4, [][]byte{msg(7, unix.AF_INET, 0, address(unix.IFA_LOCAL, "10.0.0.3"), address(unix.IFA_ADDRESS, "8.8.8.8"))}},
		{"temporary", 7, discovery.IPv6, [][]byte{v6(other, 1)}},
		{"tentative", 7, discovery.IPv6, [][]byte{v6(other, unix.IFA_F_TENTATIVE)}},
		{"DAD failure", 7, discovery.IPv6, [][]byte{v6(other, 0, flags(unix.IFA_F_DADFAILED))}},
		{"deprecated", 7, discovery.IPv6, [][]byte{v6(other, 0, flags(unix.IFA_F_DEPRECATED))}},
		{"optimistic", 7, discovery.IPv6, [][]byte{v6(other, unix.IFA_F_OPTIMISTIC)}},
		{"scope", 7, discovery.IPv6, [][]byte{scope}},
		{"no preferred lifetime", 7, discovery.IPv6, [][]byte{rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other), lifetime(0, 1))}},
		{"expired", 7, discovery.IPv6, [][]byte{rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other), lifetime(0, 0))}},
		{"documentation", 7, discovery.IPv6, [][]byte{v6("2001:db8::1", 0)}},
		{"mapped", 7, discovery.IPv6, [][]byte{v6("::ffff:8.8.8.8", 0)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := Select(tc.index, tc.family, tc.rows); err == nil || got != (Candidate{}) {
				t.Fatal(got, err)
			}
		})
	}
}
func TestInvalidMetadataCannotHideAmbiguity(t *testing.T) {
	prefix := v6(other, 0)
	prefix[1] = 129
	for _, row := range [][]byte{
		nil, prefix, msg(7, unix.AF_INET6, 0),
		v6(other, 0, flags(1), flags(0)),
		v6(other, 0, attr(unix.IFA_FLAGS, []byte{1})),
		v6(other, 0, address(unix.IFA_ADDRESS, other)),
		v6(other, 0, address(unix.IFA_LOCAL, "8.8.8.8")),
		rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other), attr(unix.IFA_CACHEINFO, word(2))),
		v6(other, 0, lifetime(60, 90)),
		rawMsg(7, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other), lifetime(2, 1)),
		v6(other, 0, attr(unix.IFA_TARGET_NETNSID, word(2))),
		v6(other, 0, attr(unix.IFA_FLAGS|unix.NLA_F_NET_BYTEORDER, word(1))),
		v6(other, 0, []byte{0, 0, 0, 0}), v6(other, 0, []byte{9, 0, 0, 0}), v6(other, 0, []byte{1}),
	} {
		if got, err := Select(7, discovery.IPv6, [][]byte{v6(stable, 0), row}); err != discovery.ErrInvalid || got != (Candidate{}) {
			t.Fatal(got, err)
		}
	}
}

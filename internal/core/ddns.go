package core

import (
	"net/netip"
	"reflect"
	"regexp"
	"strings"
)

// This capability targets an explicitly started local test provider only. It is
// not a provider credential, real DNS adapter or continuing synchronization grant.
type DDNSConfig struct {
	Provider string `json:"provider"`
	Endpoint string `json:"endpoint"`
	Domain   string `json:"domain"`
	IPv4     string `json:"ipv4"`
	IPv6     string `json:"ipv6"`
	TTL      int    `json:"ttl"`
}

var ddnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func canonicalDDNS(c DDNSConfig) (DDNSConfig, error) {
	if c.Provider != "fixture-v1" || len(c.Endpoint) > 64 || !endpoint(c.Endpoint) || len(c.Domain) > 253 || c.TTL < 60 || c.TTL > 86400 || c.IPv4 == "" && c.IPv6 == "" {
		return DDNSConfig{}, fail("ddns_invalid")
	}
	labels := strings.Split(c.Domain, ".")
	if len(labels) < 2 {
		return DDNSConfig{}, fail("ddns_invalid")
	}
	for _, label := range labels {
		if !ddnsLabel.MatchString(label) {
			return DDNSConfig{}, fail("ddns_invalid")
		}
	}
	for family, value := range map[int]string{4: c.IPv4, 6: c.IPv6} {
		if value == "" {
			continue
		}
		if len(value) > 64 {
			return DDNSConfig{}, fail("ddns_invalid")
		}
		ip, e := netip.ParseAddr(value)
		if e != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || family == 4 && !ip.Is4() || family == 6 && !ip.Is6() {
			return DDNSConfig{}, fail("ddns_invalid")
		}
		if family == 4 {
			c.IPv4 = ip.String()
		} else {
			c.IPv6 = ip.String()
		}
	}
	return c, nil
}
func validateDDNS(s Spec) error {
	if !namePattern.MatchString(s.Name) || s.DDNS == nil {
		return fail("ddns_invalid")
	}
	c, e := canonicalDDNS(*s.DDNS)
	if e != nil {
		return e
	}
	expected := Spec{Kind: "ddns", Name: s.Name, Enabled: s.Enabled, DDNS: &c}
	if !reflect.DeepEqual(s, expected) {
		return fail("ddns_invalid")
	}
	return nil
}

package core

import (
	"net"
	"strconv"
)

func configServices(current []Spec, after Spec) []Spec {
	out := append([]Spec{}, current...)
	for i, s := range out {
		if s.Name == after.Name {
			out[i] = after
			return out
		}
	}
	return append(out, after)
}
func validateServices(services []Spec) error {
	if len(services) > 128 {
		return fail("capacity")
	}
	staticCount := 0
	ipdbCount := 0
	certificateCount := 0
	ddnsCount := 0
	stunCount := 0
	priorities := map[[2]int]bool{}
	names := map[string]bool{}
	links := map[string][]string{}
	listeners := map[string]Spec{}
	bindings := map[string]bool{}
	for _, s := range services {
		if validate(s) != nil || names[s.Name] {
			return fail("invalid_saved_spec")
		}
		if s.Kind == "static" {
			staticCount++
			if staticCount > 16 {
				return fail("site_limit")
			}
		}
		names[s.Name] = true
		if serviceKind(s) == "http" {
			key := s.Listen + "\x00" + httpRouteAuthority(s) + "\x00" + httpRoutePrefix(s)
			if bindings[key] {
				return fail("http_rule_conflict")
			}
			bindings[key] = true
		}
		if s.Kind == "stun" {
			stunCount++
			if stunCount > 8 {
				return fail("stun_limit")
			}
			continue
		}
		if s.Kind == "ddns" {
			ddnsCount++
			if ddnsCount > 8 {
				return fail("ddns_limit")
			}
			continue
		}
		if s.Kind == "certificate" {
			certificateCount++
			if certificateCount > 16 {
				return fail("certificate_limit")
			}
			continue
		}
		if s.Kind == "ipdb" {
			if s.Enabled && s.IPDBPriority > 0 {
				key := [2]int{s.Database.Family, s.IPDBPriority}
				if priorities[key] {
					return fail("ipdb_priority_conflict")
				}
				priorities[key] = true
			}
			ipdbCount++
			if ipdbCount > 4 {
				return fail("ipdb_limit")
			}
			continue
		}
		if s.Enabled {
			if old, exists := listeners[s.Listen]; exists && !sharedHTTPPair(old, s) {
				return fail("listen_conflict")
			}
			listeners[s.Listen] = s
			target := s.Target
			if s.BackendDNS != nil {
				a, p, ok := backendDNSTarget(s)
				if !ok {
					return fail("invalid_saved_spec")
				}
				target = net.JoinHostPort(a.String(), strconv.Itoa(p))
			}
			links[s.Listen] = append(links[s.Listen], target)
		}
	}
	color := map[string]int{}
	var cycle func(string) bool
	cycle = func(at string) bool {
		if color[at] == 1 {
			return true
		}
		if color[at] == 2 {
			return false
		}
		color[at] = 1
		for _, next := range links[at] {
			if next != "" && cycle(next) {
				return true
			}
		}
		color[at] = 2
		return false
	}
	for start := range links {
		if cycle(start) {
			return fail("forward_cycle")
		}
	}
	return nil
}

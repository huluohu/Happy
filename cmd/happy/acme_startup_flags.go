package main

import (
	"errors"
	"flag"
	"strconv"
)

type nativeACMEStartup struct {
	frontend, recovery, dns01, http01 string
	watch, duplicate                  bool
}

// Track parser assignments rather than raw argv: a flag-shaped path can be a
// value. Defer the fixed diagnostic so flag never echoes a repeated private path.
func bindNativeACMEStartup(fs *flag.FlagSet) *nativeACMEStartup {
	cfg := new(nativeACMEStartup)
	once := func(name, usage string, dst *string) {
		seen := false
		fs.Func(name, "`string` "+usage, func(value string) error {
			if seen {
				cfg.duplicate = true
				return nil
			}
			seen = true
			*dst = value
			return nil
		})
	}
	once("frontend-acme-profile", "owner-private native ACME profile for existing shared HTTPS routes", &cfg.frontend)
	once("management-acme-recover", "owner-private native manifest for restoring one already issued management renewal", &cfg.recovery)
	once("management-acme-renew-dns01", "owner-private plan for automatic native DNS-01 renewal", &cfg.dns01)
	once("management-acme-renew-http01", "explicit bounded automatic native ACME renewal; fixed IPv4 loopback HTTP-01 bind", &cfg.http01)
	seenWatch := false
	fs.BoolFunc("management-acme-watch", "watch the pinned recovery manifest for one sealed result; never request an order", func(value string) error {
		if seenWatch {
			cfg.duplicate = true
			return nil
		}
		seenWatch = true
		watch, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("parse error")
		}
		cfg.watch = watch
		return nil
	})
	return cfg
}

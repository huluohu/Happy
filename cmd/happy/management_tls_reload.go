package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"log"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"happy.local/happy/internal/core"
)

const (
	tlsRotationCandidateFlag = "management-tls-rotation-candidate"
	tlsRotationPublicFlag    = "management-tls-rotation-public-chain"
	tlsRotationCurrentFlag   = "management-tls-rotation-current-sha256"
	tlsRotationNextFlag      = "management-tls-rotation-next-sha256"
)

type nativeTLSRotation struct{ candidate, publicChain, current, approved string }

func (r nativeTLSRotation) enabled() bool { return r.candidate != "" || r.publicChain != "" }

func (r *nativeTLSRotation) bind(fs *flag.FlagSet) {
	fs.StringVar(&r.candidate, tlsRotationCandidateFlag, "", "already-issued owner-private native TLS rotation candidate")
	fs.StringVar(&r.publicChain, tlsRotationPublicFlag, "", "already-issued public PEM chain; retain the existing native TLS key")
	fs.StringVar(&r.current, tlsRotationCurrentFlag, "", "exact SHA-256 of the native TLS leaf eligible for scheduled replacement")
	fs.StringVar(&r.approved, tlsRotationNextFlag, "", "exact SHA-256 of the approved replacement native TLS leaf")
}

func (r nativeTLSRotation) validate(fs *flag.FlagSet, reload bool, active string) error {
	requested := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case tlsRotationCandidateFlag, tlsRotationPublicFlag, tlsRotationCurrentFlag, tlsRotationNextFlag:
			requested = true
		}
	})
	if !requested {
		return nil
	}
	digest := func(s string) bool {
		_, err := hex.DecodeString(s)
		return err == nil && len(s) == 64 && s == strings.ToLower(s)
	}
	selected := r.candidate
	if selected == "" {
		selected = r.publicChain
	} else if r.publicChain != "" {
		return errors.New("management_tls_rotation_requires_confirmed_native_reload")
	}
	if !reload || runtime.GOOS != "linux" || !filepath.IsAbs(selected) || filepath.Clean(selected) != selected ||
		selected == "/" || selected == active || !filepath.IsAbs(active) || filepath.Clean(active) != active ||
		!digest(r.current) || !digest(r.approved) || r.current == r.approved {
		return errors.New("management_tls_rotation_requires_confirmed_native_reload")
	}
	return nil
}

func watchManagementTLS(ctx context.Context, m *core.ManagementTLS, origin, active string, rotation nativeTLSRotation) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var failing, rotationFailing bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if rotation.enabled() {
				var staged bool
				var err error
				if rotation.publicChain != "" {
					staged, err = core.StageDueManagementTLSChain(origin, active, rotation.publicChain, rotation.current, rotation.approved)
				} else {
					staged, err = core.StageDueManagementTLS(origin, active, rotation.candidate, rotation.current, rotation.approved)
				}
				if err != nil && !rotationFailing {
					log.Print("management_tls_rotation_not_staged")
				} else if staged {
					log.Print("management_tls_rotation_staged")
				}
				rotationFailing = err != nil
			}
			changed, err := m.Reload()
			if err != nil {
				if !failing {
					log.Print("management_tls_reload_rejected: current certificate retained")
				}
				failing = true
				continue
			}
			failing = false
			if changed {
				log.Print("management_tls_reload_activated")
			}
		}
	}
}

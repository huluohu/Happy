package cloudstorage

import (
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConsentStateOnlyExactOwnerProviderAndStateCanConsume(t *testing.T) {
	now := time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
	state, challenge, handle, err := newRegionalConsent("google", "session-owner", now, true)
	if err != nil || len(state) != 43 || len(challenge) != 43 {
		t.Fatal("missing state or S256 challenge", err)
	}
	for _, bad := range [][3]string{{"baidu", "session-owner", state}, {"google", "session-other", state}, {"google", "session-owner", challenge}} {
		if verifier, ok := handle.consume(bad[0], bad[1], bad[2], now); ok || verifier != "" {
			t.Fatal("wrong callback accepted")
		}
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			verifier, ok := handle.consume("google", "session-owner", state, now)
			if ok {
				hash := sha256.Sum256([]byte(verifier))
				if base64.RawURLEncoding.EncodeToString(hash[:]) != challenge {
					t.Error("S256 verifier did not verify")
				}
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("accepted %d exchanges", winners.Load())
	}
}

func TestRegionalConsentExpiredCancellationAndProviderWithoutPKCE(t *testing.T) {
	now := time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
	state, challenge, h, err := newRegionalConsent("baidu", "owner", now, false)
	if err != nil || challenge != "" {
		t.Fatal("invalid non-PKCE initiation", err)
	}
	if verifier, ok := h.consume("baidu", "owner", state, now); !ok || verifier != "" {
		t.Fatal("non-PKCE handshake should have no verifier")
	}
	for _, cancel := range []bool{false, true} {
		state, _, h, err := newRegionalConsent("google", "owner", now, true)
		if err != nil {
			t.Fatal(err)
		}
		when := now.Add(5 * time.Minute)
		if cancel {
			h.cancel()
			when = now
		}
		if verifier, ok := h.consume("google", "owner", state, when); ok || verifier != "" {
			t.Fatal("expired or cancelled grant accepted")
		}
	}
}

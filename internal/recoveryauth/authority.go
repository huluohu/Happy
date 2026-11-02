package recoveryauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
)

func (a *Authority) available() bool { return a != nil && a.p != nil }
func providerError(e error) error {
	if errors.Is(e, errDenied) {
		return errDenied
	}
	if errors.Is(e, errNotApplied) {
		return errUnavailable
	}
	return errUnknown
}
func validState(s *state) bool {
	return identifier(s.issuer) && identifier(s.epoch) && s.wall > 0 && s.wall <= 9007199254740811 && s.ticks >= 0 && s.ticks <= math.MaxInt64-180 && len(s.records) <= 128 && len(s.attempts) <= 128 && s.records != nil && s.attempts != nil
}
func trusted(s *state, b Binding, keyID string) (registration, bool) {
	r, ok := s.records[recordKey{b.Deployment, b.Subject}]
	return r, ok && r.active && r.kind == independent && r.version == b.TrustVersion && identifier(r.keyID) && (keyID == "" || keyID == r.keyID)
}
func (a *Authority) Prepare(b Binding) (Challenge, error) {
	if !a.available() {
		return Challenge{}, errUnavailable
	}
	if !validBinding(b) {
		return Challenge{}, errDenied
	}
	var c payload
	e := a.p.update(func(s *state) error {
		if !validState(s) {
			return errDenied
		}
		r, ok := trusted(s, b, "")
		if !ok {
			return errDenied
		}
		for nonce, v := range s.attempts {
			if (v.phase == "reserved" || v.phase == "uncertain") && v.payload.Binding.Deployment == b.Deployment {
				return errDenied
			}
			if v.phase == "issued" && (v.payload.Epoch != s.epoch || s.wall >= v.payload.Expires || s.ticks >= v.deadline) {
				delete(s.attempts, nonce)
			}
		}
		if len(s.attempts) >= 128 {
			return errDenied
		}
		var nonce [32]byte
		reader := a.entropy
		if reader == nil {
			reader = rand.Reader
		}
		if _, e := io.ReadFull(reader, nonce[:]); e != nil {
			return errDenied
		}
		n := hex.EncodeToString(nonce[:])
		if !lowerHex(n, 64) {
			return errDenied
		}
		if _, exists := s.attempts[n]; exists {
			return errDenied
		}
		c = payload{1, "independent-Happy-recovery", s.issuer, s.epoch, r.keyID, n, s.wall, s.wall + 180, b}
		s.attempts[n] = attempt{c, s.ticks + 180, "issued"}
		return nil
	})
	if e != nil {
		return Challenge{}, providerError(e)
	}
	raw, _ := json.Marshal(c)
	return Challenge{private: &challengeData{raw}}, nil
}
func authenticate(s *state, p proof, b Binding) (attempt, error) {
	c := p.Challenge
	if !validState(s) || !validBinding(b) || c.Binding != b || c.Issuer != s.issuer {
		return attempt{}, errDenied
	}
	r, ok := trusted(s, b, c.KeyID)
	if !ok || !ed25519.Verify(ed25519.PublicKey(r.publicKey[:]), message(c), signatureBytes(p)) {
		return attempt{}, errDenied
	}
	v, ok := s.attempts[c.Nonce]
	if !ok || v.payload != c {
		return attempt{}, errDenied
	}
	switch v.phase {
	case "issued", "reserved", "uncertain", "closed":
	default:
		return attempt{}, errDenied
	}
	return v, nil
}
func (a *Authority) Reserve(raw []byte, b Binding) (Status, error) {
	return a.transition(raw, b, false)
}
func (a *Authority) MarkUncertain(raw []byte, b Binding) (Status, error) {
	return a.transition(raw, b, true)
}
func (a *Authority) transition(raw []byte, b Binding, uncertain bool) (Status, error) {
	out := status("")
	if !a.available() {
		return out, errUnavailable
	}
	p, e := decode(raw)
	if e != nil {
		return out, e
	}
	e = a.p.update(func(s *state) error {
		v, e := authenticate(s, p, b)
		if e != nil {
			return e
		}
		if uncertain {
			if v.phase != "reserved" && v.phase != "uncertain" {
				return errDenied
			}
			v.phase = "uncertain"
		} else {
			if v.phase != "issued" || p.Challenge.Epoch != s.epoch || s.wall < p.Challenge.Created || s.wall >= p.Challenge.Expires || s.ticks >= v.deadline {
				return errDenied
			}
			for nonce, other := range s.attempts {
				if nonce != p.Challenge.Nonce && other.payload.Binding.Deployment == b.Deployment && (other.phase == "reserved" || other.phase == "uncertain") {
					return errDenied
				}
			}
			v.phase = "reserved"
		}
		s.attempts[p.Challenge.Nonce] = v
		out = status(v.phase)
		return nil
	})
	if e != nil {
		return status(""), providerError(e)
	}
	return out, nil
}
func (a *Authority) Inspect(raw []byte, b Binding) (Status, error) {
	out := status("")
	if !a.available() {
		return out, errUnavailable
	}
	p, e := decode(raw)
	if e != nil {
		return out, e
	}
	s, e := a.p.snapshot()
	if e != nil {
		return out, errUnavailable
	}
	v, e := authenticate(&s, p, b)
	if e != nil {
		return out, e
	}
	return status(v.phase), nil
}

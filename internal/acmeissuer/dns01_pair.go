package acmeissuer

import (
	"context"
	"slices"

	"golang.org/x/crypto/acme"
)

func matchOwnedOrderIdentifiers(got, expected []acme.AuthzID, pair bool) bool {
	if !pair || len(got) != 2 || len(expected) != 2 {
		return slices.Equal(got, expected)
	}
	return slices.Equal(got, expected) || got[0] == expected[1] && got[1] == expected[0]
}

func matchOwnedAuthSet(got, expected []string, pair bool) bool {
	if !pair || len(got) != 2 || len(expected) != 2 {
		return slices.Equal(got, expected)
	}
	return slices.Equal(got, expected) || got[0] == expected[1] && got[1] == expected[0]
}

// An RFC 8555 pair uses the base name in both authorization objects.
// The exact wildcard bit distinguishes them; order/list positions do not.
func (g *guardedTransport) bindOwnedAuthorization(resource, name string, raw []byte) bool {
	if !g.dnsPair {
		return g.authorizationMatches(g.authNames[resource], name, raw)
	}
	bound, found := g.authNames[resource]
	if !found || len(g.names) != 2 || name != g.names[1] {
		return false
	}
	var claim string
	switch string(raw) {
	case "", "false":
		claim = name
	case "true":
		claim = "*." + name
	default:
		return false
	}
	if bound != "" {
		return claim == bound
	}
	for _, already := range g.authNames {
		if claim == already {
			return false
		}
	}
	g.authNames[resource] = claim
	return true
}

type ownedDNSProof struct {
	resource, name, value string
	challenge             *acme.Challenge
}

// Read and bind the entire granted pair before any TXT mutation. Proofs
// share one fixed owner and are applied/removed independently, never as a
// whole RRset replacement. No reused authorization or repeat dispatch.
func (c *Controller) completeOwnedDNS01Pair(ctx context.Context, client *acme.Client, g *guardedTransport, check func() error,
	record *Record, resources, names []string) error {
	if !validOwnedDNS01Pair(names) || len(resources) != 2 || resources[0] == resources[1] {
		return ErrDenied
	}
	proofs := map[string]ownedDNSProof{}
	seenChallenge, seenProof := map[string]bool{}, map[string]bool{}
	for _, resource := range resources {
		if !g.allowed(resource) {
			return ErrDenied
		}
		a, err := client.GetAuthorization(ctx, resource)
		if err != nil || a == nil || a.Identifier.Type != "dns" || a.Status != acme.StatusPending {
			return ErrDenied
		}
		name := g.authNames[resource]
		if !slices.Contains(names, name) || !authorizationNameMatches(name, a.Identifier.Value, a.Wildcard, true) || proofs[name].name != "" {
			return ErrDenied
		}
		var challenge *acme.Challenge
		for _, ch := range a.Challenges {
			if ch == nil || ch.Type != "dns-01" {
				continue
			}
			if challenge != nil || ch.Status != acme.StatusPending || !g.allowed(ch.URI) || !challengeTokenValid(ch.Token) || seenChallenge[ch.URI] {
				return ErrDenied
			}
			challenge = ch
		}
		if challenge == nil {
			return ErrDenied
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil || seenProof[value] {
			return ErrDenied
		}
		seenChallenge[challenge.URI], seenProof[value] = true, true
		proofs[name] = ownedDNSProof{resource, name, value, challenge}
	}
	g.dnsPairAllowed = seenChallenge
	for _, name := range names {
		p := proofs[name]
		if p.name != name || check() != nil {
			return ErrDenied
		}
		if err := c.completeOwnedDNS01(ctx, client, check, record, p.challenge, p.resource, p.name, p.value); err != nil {
			return err
		}
	}
	return nil
}

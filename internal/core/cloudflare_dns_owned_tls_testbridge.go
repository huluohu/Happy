//go:build happy_owned_tls_test

package core

import "happy.local/happy/internal/ddnscloudflare"

// LoadOwnedCloudflareDNSCredentialsForTest exists only in explicitly tagged tests.
// Original private-file validation and sealed lifetime remain mandatory.
func LoadOwnedCloudflareDNSCredentialsForTest(path, address string, trustPEM []byte) (*CloudflareDNSCredentials, error) {
	c, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		return nil, e
	}
	for _, entry := range c.state.entries {
		client, ok := entry.client.(*ddnscloudflare.Client)
		if !ok || ddnscloudflare.BindOwnedTLSFixtureForTest(client, address, trustPEM) != nil {
			c.Close()
			return nil, fail("cloudflare_credentials_unavailable")
		}
	}
	return c, nil
}

package main

import "fmt"

const frpXTCPProxyName = "happy-peer-xtcp"

func renderXTCPPeer(p frpPeer, secret, gateAddress, gatePath string) string {
	if p.role == "relay" {
		// The same private gate, configured to admit the named XTCP proxy
		// in addition to the non-public STCP fallback service.
		return renderSTCPPeer(p, "", gateAddress, gatePath)
	}
	// Stock FRP follows OTHER-ADDRESS. Only an operator-controlled local
	// STUN service (including its alternate responder) is supported here.
	header := frpPeerClientHeader(p) + fmt.Sprintf("natHoleStunServer = \"127.0.0.1:%d\"\n", p.stun)
	if p.role == "visitor" {
		return header + fmt.Sprintf(`
[[visitors]]
name = "happy-peer-access"
type = "xtcp"
serverName = "%s"
secretKey = "%s"
bindAddr = "127.0.0.1"
bindPort = %d
fallbackTo = "happy-peer-fallback"
fallbackTimeoutMs = 3500
natTraversal.disableAssistedAddrs = true

[[visitors]]
name = "happy-peer-fallback"
type = "stcp"
serverName = "%s"
secretKey = "%s"
bindAddr = "127.0.0.1"
bindPort = -1
`, frpXTCPProxyName, secret, p.visitor, frpSTCPProxyName, secret)
	}
	return header + fmt.Sprintf(`
[[proxies]]
name = "%s"
type = "xtcp"
secretKey = "%s"
localIP = "127.0.0.1"
localPort = %d
natTraversal.disableAssistedAddrs = true

[[proxies]]
name = "%s"
type = "stcp"
secretKey = "%s"
localIP = "127.0.0.1"
localPort = %d
`, frpXTCPProxyName, secret, p.target, frpSTCPProxyName, secret, p.target)
}

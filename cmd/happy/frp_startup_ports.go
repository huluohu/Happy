package main

type frpNamedStartupOptions struct {
	enabled  bool
	reserved []int
	ordinary []int
	http01   frpHTTP01Port
}

// Approved HTTP-01 renewal opens its exact TCP4 listener only when due.
// A momentarily free socket is not permission to occupy the challenge port.
type frpHTTP01Port int

func (o *frpNamedStartupOptions) reserveHTTP01(port int) {
	o.reserved = append(o.reserved, port)
	o.http01 = frpHTTP01Port(port)
}

// Called only after peer validation excludes wildcard and IPv6 addresses.
// Visitors always bind 127.0.0.1; the relay binds its selected IPv4 address.
// A connector's destination and a visitor's remote relay are not local binds.
func (p frpHTTP01Port) conflicts(role, relayIP string, localPort int) bool {
	return p != 0 && int(p) == localPort && (role == "visitor" || role == "relay" && relayIP == "127.0.0.1")
}

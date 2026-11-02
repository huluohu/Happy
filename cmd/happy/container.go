package main

import (
	"errors"
	"net"
)

// managementBindAddress keeps the native loopback default. Container publication
// is explicit and must preserve the canonical HTTP Host/Origin port; it does not
// authorize remote clients or configure a host firewall.
func managementBindAddress(listen, override string) (string, error) {
	if !validManagementAddress(listen) {
		return "", errors.New("management listener must use 127.0.0.1 with a fixed high port")
	}
	if override == "" {
		return listen, nil
	}
	_, port, _ := net.SplitHostPort(listen)
	if override != "0.0.0.0:"+port {
		return "", errors.New("container bind must use 0.0.0.0 with the same canonical management port")
	}
	return override, nil
}

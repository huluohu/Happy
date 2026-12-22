package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// managementServing recognizes a listener that is ready, or one that is
// waiting for its first owner; both are a running service for a health check.
func managementServing(raw []byte) bool {
	status := bytes.TrimSpace(raw)
	return bytes.Equal(status, []byte(`{"status":"ready"}`)) || bytes.Equal(status, []byte(`{"status":"setup"}`))
}

// checkManagementHealth never opens data/custody, follows redirects, uses an
// environment proxy, sends credentials or reads unbounded response bodies.
func checkManagementHealth(address string) error {
	return checkManagementHealthAuthority(address, address)
}
func checkManagementHealthAuthority(address, authority string) error {
	failure := errors.New("management_not_ready")
	_, port, splitError := net.SplitHostPort(address)
	if !validManagementAddress(address) || splitError != nil || (authority != address && authority != "localhost:"+port) {
		return failure
	}
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 4096}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, e := http.NewRequest("GET", "http://"+address+"/health/ready", nil)
	if e != nil {
		return failure
	}
	request.Host = authority
	response, e := client.Do(request)
	if e != nil {
		return failure
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return failure
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, 129))
	if e != nil || len(raw) > 128 || !managementServing(raw) {
		return failure
	}
	return nil
}

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const ownerEnrollmentStatusCommand = "owner-enrollment-status"

var errOwnerEnrollmentStatusUsage = errors.New("owner_enrollment_status_usage")
var errOwnerEnrollmentStatusUnavailable = errors.New("owner_enrollment_status_unavailable")

// Observe only the public authentication mode from the specified local
// management listener. Do not store or forward the discarded login-intent cookie.
func runOwnerEnrollmentStatus(args []string, output io.Writer) error {
	if (len(args) != 2 && len(args) != 6) || args[0] != "--listen" || !validManagementAddress(args[1]) {
		return errOwnerEnrollmentStatusUsage
	}
	origin := "http://" + args[1]
	var transport *http.Transport
	if len(args) == 6 {
		// No system-root or plaintext fallback for an explicitly selected
		// HTTPS installation, including the split-storage container.
		if args[2] != "--management-origin" || args[4] != "--management-ca" || args[5] == "" {
			return errOwnerEnrollmentStatusUsage
		}
		origin = args[3]
		var err error
		transport, err = localManagementProbeTransport(args[1], origin, args[5])
		if err != nil {
			return errOwnerEnrollmentStatusUnavailable
		}
		transport.DisableCompression = true
	} else {
		transport = &http.Transport{
			DialContext:            (&net.Dialer{Timeout: time.Second}).DialContext,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			ResponseHeaderTimeout:  time.Second,
			MaxResponseHeaderBytes: 4096,
		}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(origin + "/api/auth/mode")
	if err != nil {
		return errOwnerEnrollmentStatusUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errOwnerEnrollmentStatusUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 129))
	if err != nil || len(raw) > 128 {
		return errOwnerEnrollmentStatusUnavailable
	}
	var status string
	switch string(bytes.TrimSpace(raw)) {
	case `{"kind":"bootstrap-token"}`, `{"kind":"first-run"}`:
		status = "owner_enrollment_required"
	case `{"kind":"local-account"}`:
		status = "owner_enrolled_login_not_checked"
	case `{"kind":"recovery"}`:
		status = "owner_recovery_required"
	default:
		return errOwnerEnrollmentStatusUnavailable
	}
	if _, err := fmt.Fprintln(output, status); err != nil {
		return errOwnerEnrollmentStatusUnavailable
	}
	return nil
}

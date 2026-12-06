package core

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type FRPPeerStatus struct {
	Enabled   bool   `json:"enabled"`
	Relay     string `json:"relay"`
	Connector string `json:"connector"`
	Visitor   string `json:"visitor"`
}

func OpenFRPPeerStatusRoot(dir string) (*os.Root, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || len(dir) > 4096 {
		return nil, fail("frp_peer_status_directory_invalid")
	}
	return openLocalPrivateInputRoot(dir)
}

func validFRPPeerStatus(role, state string) bool {
	switch role {
	case "relay", "connector", "visitor":
	default:
		return false
	}
	switch state {
	case "starting", "running", "revoked", "stopped":
		return true
	case "probe-match", "probe-failed":
		return role == "visitor"
	}
	return false
}

// PublishFRPPeerStatus only writes the fixed role slot. The caller must hold
// its role lock. Neither the probe payload nor any configuration is serialized.
func PublishFRPPeerStatus(root *os.Root, role, state string, now time.Time) error {
	if root == nil || !validFRPPeerStatus(role, state) {
		return fail("frp_peer_status_invalid")
	}
	tmp := ".frp-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = fmt.Fprintf(f, "%d %s\n", now.UnixNano(), state)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Rename(tmp, role+".status")
}

func ReadFRPPeerStatus(root *os.Root, now time.Time) FRPPeerStatus {
	if root == nil {
		return FRPPeerStatus{}
	}
	read := func(role string) string {
		raw, err := localRead(root, role+".status", 48)
		if err != nil {
			return "unknown"
		}
		stamp, state, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), " ")
		t, err := strconv.ParseInt(stamp, 10, 64)
		if !ok || err != nil || !validFRPPeerStatus(role, state) ||
			strconv.FormatInt(t, 10)+" "+state+"\n" != string(raw) {
			return "unknown"
		}
		age := now.Sub(time.Unix(0, t))
		maxAge := 4 * time.Second
		if state == "revoked" || state == "stopped" {
			maxAge = 24 * time.Hour
		}
		if age < 0 || age >= maxAge {
			return "unknown"
		}
		return state
	}
	return FRPPeerStatus{Enabled: true, Relay: read("relay"), Connector: read("connector"), Visitor: read("visitor")}
}

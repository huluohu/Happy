package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// HTTPTextSummary is metadata only, never an executable text policy.
type HTTPTextSummary struct {
	Version    string `json:"version"`
	Status     int    `json:"status"`
	BodyBytes  int    `json:"bodyBytes"`
	BodySHA256 string `json:"bodySHA256"`
}

type ServiceSummary struct {
	HTTPText                      *HTTPTextSummary     `json:"httpText,omitempty"`
	HTTPTransfer                  *HTTPTransferPolicy  `json:"httpTransfer,omitempty"`
	BackendPoolCount              int                  `json:"backendPoolCount,omitempty"`
	BackendPoolMode               string               `json:"backendPoolMode,omitempty"`
	BackendPoolFingerprint        string               `json:"backendPoolFingerprint,omitempty"`
	HTTPPlaintext                 *HTTPPlaintextPolicy `json:"httpPlaintext,omitempty"`
	HTTPCORSExposeCount           int                  `json:"httpCORSExposeCount,omitempty"`
	HTTPCORSFingerprint           string               `json:"httpCORSFingerprint,omitempty"`
	HTTPCORSOriginCount           int                  `json:"httpCORSOriginCount,omitempty"`
	HTTPResponseHeaderNames       []string             `json:"httpResponseHeaderNames,omitempty"`
	HTTPResponseHeaderFingerprint string               `json:"httpResponseHeaderFingerprint,omitempty"`
	HTTPAction                    string               `json:"httpAction,omitempty"`
	HTTPRedirectDestination       string               `json:"httpRedirectDestination,omitempty"`
	HTTPRedirectURLFingerprint    string               `json:"httpRedirectURLFingerprint,omitempty"`
	HTTPRedirectStatus            int                  `json:"httpRedirectStatus,omitempty"`
	HTTPRedirectQuery             string               `json:"httpRedirectQuery,omitempty"`
	HTTPHost                      string               `json:"httpHost,omitempty"`
	HTTPPreserveHost              bool                 `json:"httpPreserveHost,omitempty"`
	HTTPForwardHeaders            string               `json:"httpForwardHeaders,omitempty"`
	HTTPPathPrefix                string               `json:"httpPathPrefix,omitempty"`
	HTTPStripPrefix               bool                 `json:"httpStripPrefix,omitempty"`
	Network                       *NetworkPolicy       `json:"network,omitempty"`
	CertificateFingerprint        string               `json:"certificateFingerprint,omitempty"`
	IPDBPriority                  int                  `json:"ipdbPriority,omitempty"`
	Database                      *IPDatabase          `json:"database,omitempty"`
	TCPMaxConnections             int                  `json:"tcpMaxConnections,omitempty"`
	TCPIdleSeconds                int                  `json:"tcpIdleSeconds,omitempty"`
	UDPIdleSeconds                int                  `json:"udpIdleSeconds,omitempty"`
	UDPMaxSessions                int                  `json:"udpMaxSessions,omitempty"`
	Site                          string               `json:"site,omitempty"`
	SiteDigest                    string               `json:"siteDigest,omitempty"`
	Name                          string               `json:"name"`
	Kind                          string               `json:"kind"`
	Listen                        string               `json:"listen"`
	Target                        string               `json:"target"`
	Enabled                       bool                 `json:"enabled"`
	UpstreamScheme                string               `json:"upstreamScheme,omitempty"`
	TLSServerName                 string               `json:"tlsServerName,omitempty"`
	TLSRootFingerprint            string               `json:"tlsRootFingerprint,omitempty"`
	WebSocket                     bool                 `json:"webSocket,omitempty"`
	WebSocketMaxSeconds           int                  `json:"webSocketMaxSeconds,omitempty"`
}

// Model/tool read results expose a policy summary, never the entire trust document.
func SummarizeServices(services []Spec) []ServiceSummary {
	out := []ServiceSummary{}
	for _, s := range services {
		scheme := ""
		if serviceKind(s) == "http" && httpAction(s) == "proxy" {
			scheme = upstreamScheme(s)
		}
		fingerprint := ""
		if s.TLSRootPEM != "" {
			h := sha256.Sum256([]byte(s.TLSRootPEM))
			fingerprint = hex.EncodeToString(h[:])
		}
		certFingerprint := ""
		if s.CertificatePEM != "" {
			certFingerprint = certificateHash([]byte(s.CertificatePEM))
		}
		out = append(out, ServiceSummary{HTTPTransfer: copyHTTPTransfer(s.HTTPTransfer), HTTPPlaintext: copySpec(s).HTTPPlaintext, HTTPPathPrefix: s.HTTPPathPrefix, HTTPStripPrefix: s.HTTPStripPrefix, Network: copyNetwork(s.Network), CertificateFingerprint: certFingerprint, IPDBPriority: s.IPDBPriority, Database: s.Database, TCPMaxConnections: s.TCPMaxConnections, TCPIdleSeconds: s.TCPIdleSeconds, UDPIdleSeconds: s.UDPIdleSeconds, UDPMaxSessions: s.UDPMaxSessions, Site: s.Site, SiteDigest: s.SiteDigest, Name: s.Name, Kind: serviceKind(s), Listen: s.Listen, Target: s.Target, Enabled: s.Enabled, UpstreamScheme: scheme, TLSServerName: s.TLSServerName, TLSRootFingerprint: fingerprint, WebSocket: s.WebSocket, WebSocketMaxSeconds: s.WebSocketMaxSeconds})
		out[len(out)-1].HTTPHost = s.HTTPHost
		out[len(out)-1].HTTPPreserveHost = s.HTTPPreserveHost
		if serviceKind(s) == "http" {
			if s.BackendPool != nil {
				summary := &out[len(out)-1]
				summary.BackendPoolCount = 1 + len(s.BackendPool.Targets)
				summary.BackendPoolMode = s.BackendPool.Mode
				raw, _ := json.Marshal(s.BackendPool)
				h := sha256.Sum256(raw)
				summary.BackendPoolFingerprint = hex.EncodeToString(h[:])
			}
			summary := &out[len(out)-1]
			summary.HTTPAction = httpAction(s)
			if isHTTPText(s) && s.HTTPText != nil {
				h := sha256.Sum256([]byte(s.HTTPText.Body))
				summary.HTTPText = &HTTPTextSummary{Version: s.HTTPText.Version, Status: s.HTTPText.Status, BodyBytes: len(s.HTTPText.Body), BodySHA256: hex.EncodeToString(h[:])}
			}
			if s.HTTPCORS != nil {
				raw, _ := json.Marshal(canonicalCORS(s.HTTPCORS))
				hash := sha256.Sum256(raw)
				summary.HTTPCORSFingerprint = hex.EncodeToString(hash[:])
				summary.HTTPCORSOriginCount = len(s.HTTPCORS.Origins)
				summary.HTTPCORSExposeCount = len(s.HTTPCORS.ExposeHeaders)
			}
			if len(s.HTTPResponseHeaders) > 0 {
				rows := canonicalResponseHeaders(s.HTTPResponseHeaders)
				for _, row := range rows {
					summary.HTTPResponseHeaderNames = append(summary.HTTPResponseHeaderNames, row.Name)
				}
				raw, _ := json.Marshal(rows)
				hash := sha256.Sum256(raw)
				summary.HTTPResponseHeaderFingerprint = hex.EncodeToString(hash[:])
			}

			if httpAction(s) == "redirect" {
				summary.HTTPRedirectStatus = s.HTTPRedirectStatus
				summary.HTTPRedirectQuery = s.HTTPRedirectQuery
				hash := sha256.Sum256([]byte(s.HTTPRedirectURL))
				summary.HTTPRedirectURLFingerprint = hex.EncodeToString(hash[:])
				summary.HTTPRedirectDestination = redirectPathSummary(s.HTTPRedirectURL)
			}
			out[len(out)-1].HTTPForwardHeaders = forwardingMode(s)
		}
	}
	return out
}

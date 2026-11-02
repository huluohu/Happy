package core

import (
	"happy.local/happy/internal/identity"
	"time"
)

type Error struct {
	Code string `json:"code"`
}

func (e *Error) Error() string { return e.Code }
func fail(code string) error   { return &Error{code} }

type Principal struct {
	authority            *principalAuthority
	Actor, Session, Role string
	IdentityEpoch        string
	AuthVersion          uint64
	Scoped               bool
	ServiceNames         map[string]bool
}
type Spec struct {
	BackendPool         *BackendPoolPolicy   `json:"backendPool,omitempty"`
	BackendDNS          *BackendDNSPolicy    `json:"backendDNS,omitempty"`
	HTTPPlaintext       *HTTPPlaintextPolicy `json:"httpPlaintext,omitempty"`
	FrontendProtocol    string               `json:"frontendProtocol,omitempty"`
	STUN                *STUNConfig          `json:"stun,omitempty"`
	HTTPCORS            *HTTPCORSPolicy      `json:"httpCORS,omitempty"`
	HTTPResponseHeaders []HTTPResponseHeader `json:"httpResponseHeaders,omitempty"`
	HTTPAction          string               `json:"httpAction,omitempty"`
	HTTPRedirectURL     string               `json:"httpRedirectURL,omitempty"`
	HTTPRedirectStatus  int                  `json:"httpRedirectStatus,omitempty"`
	HTTPRedirectQuery   string               `json:"httpRedirectQuery,omitempty"`
	HTTPHost            string               `json:"httpHost,omitempty"`
	HTTPPreserveHost    bool                 `json:"httpPreserveHost,omitempty"`
	HTTPForwardHeaders  string               `json:"httpForwardHeaders,omitempty"`
	HTTPPathPrefix      string               `json:"httpPathPrefix,omitempty"`
	HTTPStripPrefix     bool                 `json:"httpStripPrefix,omitempty"`
	Network             *NetworkPolicy       `json:"network,omitempty"`
	DDNS                *DDNSConfig          `json:"ddns,omitempty"`
	CertificateSHA256   string               `json:"certificateSHA256,omitempty"`
	CertificatePEM      string               `json:"certificatePEM,omitempty"`
	IPDBPriority        int                  `json:"ipdbPriority,omitempty"`
	Database            *IPDatabase          `json:"database,omitempty"`
	UDPIdleSeconds      int                  `json:"udpIdleSeconds,omitempty"`
	UDPMaxSessions      int                  `json:"udpMaxSessions,omitempty"`
	Site                string               `json:"site,omitempty"`
	SiteDigest          string               `json:"siteDigest,omitempty"`
	WebSocket           bool                 `json:"webSocket,omitempty"`
	WebSocketMaxSeconds int                  `json:"webSocketMaxSeconds,omitempty"`
	UpstreamScheme      string               `json:"upstreamScheme,omitempty"`
	TLSRootPEM          string               `json:"tlsRootPEM,omitempty"`
	TLSServerName       string               `json:"tlsServerName,omitempty"`
	Kind                string               `json:"kind,omitempty"`
	Name                string               `json:"name"`
	Listen              string               `json:"listen"`
	Target              string               `json:"target"`
	Enabled             bool                 `json:"enabled"`
}
type Plan struct {
	BackendDNS      *BackendDNSObservation `json:"backendDNS,omitempty"`
	HTTPDomainMode  string                 `json:"httpDomainMode,omitempty"`
	authority       *principalAuthority
	IdentityVersion uint64    `json:"identityVersion,omitempty"`
	IdentityEpoch   string    `json:"-"`
	AuthVersion     uint64    `json:"-"`
	Operation       string    `json:"operation,omitempty"`
	RestoreVersion  uint64    `json:"restoreVersion,omitempty"`
	ID              string    `json:"id"`
	Actor           string    `json:"actor"`
	Session         string    `json:"-"`
	Version         uint64    `json:"version"`
	Before          *Spec     `json:"before"`
	After           Spec      `json:"after"`
	Expires         time.Time `json:"expires"`
	Digest          string    `json:"digest"`
	Cancelled       bool      `json:"cancelled"`
}
type ConfigSnapshot struct {
	Version  uint64 `json:"version"`
	Services []Spec `json:"services"`
}
type Job struct {
	STUN             *STUNObservation  `json:"stun,omitempty"`
	SessionSelection *SessionSelection `json:"sessionSelection,omitempty"`
	Operation        string            `json:"operation,omitempty"`
	RestoreVersion   uint64            `json:"restoreVersion,omitempty"`
	Service          string            `json:"service,omitempty"`
	PlanID           string            `json:"planId"`
	ID               string            `json:"id"`
	Actor            string            `json:"actor"`
	Key              string            `json:"-"`
	Digest           string            `json:"digest"`
	Status           string            `json:"status"`
	Code             string            `json:"code,omitempty"`
	Version          uint64            `json:"version"`
	At               time.Time         `json:"at"`
}
type Audit struct {
	JobID   string    `json:"jobId"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Digest  string    `json:"digest"`
	Status  string    `json:"status"`
	At      time.Time `json:"at"`
	Service string    `json:"service,omitempty"`
}
type State struct {
	HTTPDiagnostics map[string]HTTPDiagnostic `json:"httpDiagnostics,omitempty"`
	IdentityVersion uint64                    `json:"-"`
	WriteBlocked    bool                      `json:"writeBlocked"`
	Snapshots       []ConfigSnapshot          `json:"snapshots"`
	Schema          int                       `json:"schema"`
	Version         uint64                    `json:"version"`
	AppliedVersion  uint64                    `json:"appliedVersion"`
	Services        []Spec                    `json:"services"`
	Jobs            []Job                     `json:"jobs"`
	Audit           []Audit                   `json:"audit"`
	Runtime         map[string]string         `json:"runtime"`
}

// diskState retains idempotency keys without exposing them to API consumers.
type diskState struct {
	State
	TLSListeners []frontendTLSPolicy `json:"tlsListeners,omitempty"`
	Identity     *identity.Book      `json:"-"`
	Keys         map[string]string   `json:"idempotencyKeys"`
}

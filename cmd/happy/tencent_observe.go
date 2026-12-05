package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"happy.local/happy/internal/core"
)

const tencentDescribeHost = "dnspod.tencentcloudapi.com"

func tencentDirectTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != tencentDescribeHost+":443" {
				return nil, errors.New("tencent_dnspod_observation_unavailable")
			}
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tencentDescribeHost},
		Protocols:              protocols,
		TLSHandshakeTimeout:    2 * time.Second,
		ResponseHeaderTimeout:  2 * time.Second,
		MaxResponseHeaderBytes: 8192,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxConnsPerHost:        1,
	}
}

type tencentTTYConsent func(context.Context, string, time.Time) bool

func tencentObserveForeground(ctx context.Context, path string, terminal io.Writer, rt http.RoundTripper, confirm tencentTTYConsent) error {
	cancelled := errors.New("tencent_dnspod_cancelled")
	unavailable := errors.New("tencent_dnspod_observation_unavailable")
	if ctx == nil || ctx.Err() != nil || terminal == nil || confirm == nil {
		return cancelled
	}
	record, read, release, err := core.LoadTencentRecordObservation(path, rt)
	if err != nil {
		return errors.New("tencent_dnspod_setup_unavailable")
	}
	defer release()
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return unavailable
	}
	id := hex.EncodeToString(token[:])
	expires := time.Now().Add(90 * time.Second)
	if _, err := fmt.Fprintf(terminal,
		"Tencent Cloud DNSPod read only: zone %s (%d), relative name %s, %s record %d, line %s.\nType the exact confirmation code within 90 seconds to request this record once: %s\n",
		record.Domain, record.DomainID, record.SubDomain, record.Type, record.RecordID, record.LineID, id,
	); err != nil {
		return unavailable
	}
	if !confirm(ctx, id, expires) || ctx.Err() != nil || !time.Now().Before(expires) {
		return cancelled
	}
	observation, err := read(ctx, time.Now())
	if err != nil {
		return unavailable
	}
	if err := json.NewEncoder(terminal).Encode(struct {
		Status  string `json:"status"`
		Value   string `json:"value"`
		TTL     uint32 `json:"ttl"`
		Enabled bool   `json:"enabled"`
	}{"observed", observation.Value.String(), observation.TTL, observation.Enabled}); err != nil {
		return unavailable
	}
	return nil
}

func runTencentObserve(args []string) error {
	if len(args) != 2 || args[0] != "--input" || args[1] == "" {
		return errors.New("tencent_dnspod_usage")
	}
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if _, supplied := os.LookupEnv(name); supplied {
			return errors.New("tencent_dnspod_trust_override")
		}
	}
	terminal, err := openLocalTerminal()
	if err != nil {
		return errors.New("tencent_dnspod_terminal_required")
	}
	defer terminal.Close()
	info, err := terminal.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("tencent_dnspod_terminal_required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	transport := tencentDirectTransport()
	defer transport.CloseIdleConnections()
	return tencentObserveForeground(ctx, args[1], terminal, transport, func(ctx context.Context, id string, expires time.Time) bool {
		return readLocalTerminalID(ctx, terminal, id, expires)
	})
}

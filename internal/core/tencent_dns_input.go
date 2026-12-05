package core

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/ddnstencent"
	"happy.local/happy/internal/jsonbound"
)

type tencentObservationInput struct {
	Version   string `json:"version"`
	Domain    string `json:"domain"`
	DomainID  uint64 `json:"domainId"`
	RecordID  uint64 `json:"recordId"`
	SubDomain string `json:"subDomain"`
	Type      string `json:"type"`
	LineID    string `json:"lineId"`
	SecretID  string `json:"secretId"`
	SecretKey string `json:"secretKey"`
}

// LoadTencentRecordObservation opens one operator-selected private snapshot and
// exposes only its reviewed record metadata and bound observation capability.
// The caller must finish the one read before releasing, and owns confirmation.
func LoadTencentRecordObservation(path string, transport http.RoundTripper) (ddnstencent.Selection, func(context.Context, time.Time) (ddnstencent.Observation, error), func(), error) {
	unavailable := fail("tencent_dnspod_setup_unavailable")
	if transport == nil || path == "" || len(path) > 4096 ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
		return ddnstencent.Selection{}, nil, nil, unavailable
	}
	raw, err := readLocalPrivateInput(path, 8192)
	if err != nil {
		return ddnstencent.Selection{}, nil, nil, unavailable
	}
	defer clear(raw)
	var config tencentObservationInput
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) ||
		strictObject(raw, map[string]bool{
			"version": true, "domain": true, "domainId": true, "recordId": true,
			"subDomain": true, "type": true, "lineId": true, "secretId": true, "secretKey": true,
		}, &config) != nil || config.Version != "tencent-dnspod-observe-v1" {
		return ddnstencent.Selection{}, nil, nil, unavailable
	}
	selection := ddnstencent.Selection{
		Domain: config.Domain, DomainID: config.DomainID, RecordID: config.RecordID,
		SubDomain: config.SubDomain, Type: config.Type, LineID: config.LineID,
	}
	key := []byte(config.SecretKey)
	defer clear(key)
	for _, c := range key {
		if c < 33 || c > 126 {
			return ddnstencent.Selection{}, nil, nil, unavailable
		}
	}
	read, release, err := ddnstencent.BindDescribeRecord(selection, config.SecretID, key, transport)
	if err != nil {
		return ddnstencent.Selection{}, nil, nil, unavailable
	}
	return selection, read, release, nil
}

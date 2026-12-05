package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) serveBulkStop(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/services/bulk-stop/preview":
		var v struct {
			Names   []string `json:"names"`
			Version uint64   `json:"version"`
		}
		if !decodeBulkStop(w, r, &v, "names", "version") {
			return
		}
		out, e := s.gateway.PreviewBulkStop(p, v.Names, v.Version)
		if e != nil {
			s.bulkStopError(w, e)
			return
		}
		write(w, 200, out)
	case "/api/services/bulk-stop/execute":
		var v struct {
			BatchID string `json:"batchId"`
			Digest  string `json:"digest"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeBulkStop(w, r, &v, "batchId", "digest", "?confirm") {
			return
		}
		out, e := s.gateway.StartBulkStop(p, v.BatchID, v.Digest, v.Confirm)
		if e != nil {
			s.bulkStopError(w, e)
			return
		}
		write(w, 202, out)
	case "/api/services/bulk-stop/status", "/api/services/bulk-stop/cancel":
		var v struct {
			BatchID string `json:"batchId"`
		}
		if !decodeBulkStop(w, r, &v, "batchId") {
			return
		}
		if r.URL.Path == "/api/services/bulk-stop/status" {
			out, e := s.gateway.BulkStopStatus(p, v.BatchID)
			if e != nil {
				s.bulkStopError(w, e)
				return
			}
			write(w, 200, out)
		} else {
			out, e := s.gateway.CancelBulkStop(p, v.BatchID)
			if e != nil {
				s.bulkStopError(w, e)
				return
			}
			write(w, 200, out)
		}
	case "/api/services/bulk-stop/receipts":
		var v struct {
			Items []core.BulkStopReceiptQuery `json:"items"`
		}
		if !decodeBulkStop(w, r, &v, "items") {
			return
		}
		out, e := s.gateway.QueryBulkStopReceipts(p, v.Items)
		if e != nil {
			s.bulkStopError(w, e)
			return
		}
		write(w, 200, struct {
			Items []core.BulkStopReceipt `json:"items"`
		}{out})
	}
}
func (s *Server) bulkStopError(w http.ResponseWriter, e error) {
	switch e.Error() {
	case "bulk_stop_unavailable":
		problem(w, 404, e.Error())
	case "bulk_stop_busy":
		problem(w, 429, e.Error())
	default:
		s.err(w, e)
	}
}

func bulkStopJSONFields(raw []byte, fields ...string) bool {
	allowed := map[string]bool{}
	required := map[string]bool{}
	for _, field := range fields {
		if field[0] == '?' {
			allowed[field[1:]] = true
		} else {
			allowed[field] = true
			required[field] = true
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		token, e = d.Token()
		key, ok := token.(string)
		if e != nil || !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
		if key == "items" {
			var items []json.RawMessage
			if json.Unmarshal(value, &items) != nil {
				return false
			}
			for _, item := range items {
				if !bulkStopJSONFields(item, "name", "childPlanId") {
					return false
				}
			}
		}
	}
	if _, e = d.Token(); e != nil {
		return false
	}
	for key := range required {
		if !seen[key] {
			return false
		}
	}
	return true
}
func decodeBulkStop(w http.ResponseWriter, r *http.Request, out any, fields ...string) bool {
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return false
	}
	if !bulkStopJSONFields(raw, fields...) || json.Unmarshal(raw, out) != nil {
		problem(w, 400, "invalid_input")
		return false
	}
	return true
}

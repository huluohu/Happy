package server

import (
	"net/http"

	"happy.local/happy/internal/core"
)

type regionalBaiduModeWriter interface {
	ChangeBaiduRelayedMode(owner, grant, expected, next string, persist func(string, func()) bool) (retired, applied bool)
}

func (s *Server) regionalBaiduSetMode(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		problem(w, 405, "method")
		return
	}
	var in struct {
		Grant    string `json:"revision"`
		Expected string `json:"expected"`
		Mode     string `json:"mode"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	connection, ok := c.(regionalBaiduModeWriter)
	if !ok {
		problem(w, 409, "baidu_mode_unavailable")
		return
	}
	if status := s.runningBuildAuthority(r, p); status != http.StatusOK {
		problem(w, status, "cloud_storage_owner_required")
		return
	}
	saved := false
	retired, drained := s.disconnectBaiduSchedule(r.Context(), p, func() bool {
		retired, applied := connection.ChangeBaiduRelayedMode(p.Session, in.Grant, in.Expected, in.Mode,
			func(binding string, retire func()) bool {
				return s.gateway.SaveBaiduRelayedMode(r.Context(), p, binding, in.Expected, in.Mode, retire) == nil
			})
		saved = applied
		return retired
	})
	switch {
	case !retired:
		problem(w, 409, "baidu_mode_unavailable")
	case !saved || !drained:
		problem(w, 409, "baidu_mode_unconfirmed")
	default:
		write(w, http.StatusOK, map[string]string{"state": "mode_saved", "mode": in.Mode})
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

func validOrdinaryFRPProxyName(name string) bool {
	return len(name) == 30 && strings.HasPrefix(name, "happy-tcp-") && strings.Trim(name[10:], "0123456789abcdef") == ""
}

func renderOrdinaryFRPAdmission(addr, path string) string {
	return fmt.Sprintf(`
[[httpPlugins]]
name = "happy-ordinary-tcp-admission"
addr = "%s"
path = "%s"
ops = ["NewProxy"]
`, addr, path)
}

func openOrdinaryFRPAdmission(control int, ports []int) (string, string, func(), error) {
	return openLoopbackFRPAdmission(append([]int{control}, ports...), "ordinary-tcp", func(path string) http.HandlerFunc {
		return ordinaryFRPAdmissionHandler(path, ports)
	})
}

// FRP's stock allowPorts applies to ports, not proxy types. Keep this
// dedicated grouped relay limited to Happy's ordinary TCP connector names.
func ordinaryFRPAdmissionHandler(path string, ports []int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != path || r.Header.Get("Content-Type") != "application/json" ||
			r.URL.Query().Get("op") != "NewProxy" || r.URL.Query().Get("version") != "0.1.0" {
			http.NotFound(w, r)
			return
		}
		body := http.MaxBytesReader(w, r.Body, 16384)
		defer body.Close()
		var data struct {
			Version string `json:"version"`
			Op      string `json:"op"`
			Content struct {
				Name string `json:"proxy_name"`
				Type string `json:"proxy_type"`
				Port int    `json:"remote_port"`
			} `json:"content"`
		}
		decoder := json.NewDecoder(body)
		var tail any
		allowed := decoder.Decode(&data) == nil && decoder.Decode(&tail) == io.EOF &&
			data.Version == "0.1.0" && data.Op == "NewProxy" &&
			data.Content.Type == "tcp" && validOrdinaryFRPProxyName(data.Content.Name) &&
			slices.Contains(ports, data.Content.Port)
		w.Header().Set("Content-Type", "application/json")
		if allowed {
			io.WriteString(w, `{"unchange":true,"reject":false}`)
		} else {
			io.WriteString(w, `{"unchange":true,"reject":true,"reject_reason":"happy_ordinary_tcp_proxy_not_admitted"}`)
		}
	}
}

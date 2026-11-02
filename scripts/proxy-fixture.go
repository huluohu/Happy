//go:build ignore

// Local browser verification fixture. Never imported by the product.
package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"time"
)

func main() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/socket" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Happy TLS WebSocket test</title><button id="start">Verify WebSocket</button><p id="status">Ready</p><script>document.querySelector('#start').onclick=()=>{const s=new WebSocket('ws://'+location.host+'/socket');window.testSocket=s;s.onopen=()=>s.send('happy');s.onmessage=e=>document.querySelector('#status').textContent=e.data;s.onclose=()=>document.querySelector('#status').textContent+='; closed';s.onerror=()=>document.querySelector('#status').textContent='error'}</script>`)
			return
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Minute))
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		b.Flush()
		for {
			h := make([]byte, 2)
			if _, err = io.ReadFull(b, h); err != nil {
				return
			}
			n := int(h[1] & 127)
			if n > 120 || h[1]&128 == 0 {
				return
			}
			mask := make([]byte, 4)
			if _, err = io.ReadFull(b, mask); err != nil {
				return
			}
			data := make([]byte, n)
			if _, err = io.ReadFull(b, data); err != nil {
				return
			}
			for i := range data {
				data[i] ^= mask[i%4]
			}
			reply := append([]byte("echo:"), data...)
			if _, err = c.Write(append([]byte{0x81, byte(len(reply))}, reply...)); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	if err := os.WriteFile("/tmp/happy-ws-public-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		log.Fatal(err)
	}
	fmt.Println("TLS fixture:", server.URL, "public CA: /tmp/happy-ws-public-ca.pem")
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt)
	<-done
}

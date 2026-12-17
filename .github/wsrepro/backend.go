// DIAGNOSTIC (not for main): plain-HTTP backend behind a real Traefik.
// Serves a page whose script opens a WebSocket (to its own host, or to
// ?ws=<host:port>) and sets document.title to the outcome, and answers the
// WebSocket upgrade on /ws. Logs every request with the client-certificate
// info Traefik forwards (passTLSClientCert), so a sent certificate is visible.
package main

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
)

const page = `<!doctype html><title>loading</title><script>
const target = new URLSearchParams(location.search).get("ws") || location.host;
const ws = new WebSocket("wss://" + target + "/ws");
ws.onmessage = () => { document.title = "ws-open"; };
ws.onerror = () => { document.title = "ws-error"; };
ws.onclose = (e) => { if (document.title === "loading") document.title = "ws-closed-" + e.code; };
</script>`

func main() {
	log.Fatal(http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cert := r.Header.Get("X-Forwarded-Tls-Client-Cert-Info")
		if cert == "" {
			cert = "no-cert"
		}
		fmt.Printf("BACKEND host=%s path=%s cert=%s\n", r.Host, r.URL.Path, cert)
		switch r.URL.Path {
		case "/ws":
			key := r.Header.Get("Sec-WebSocket-Key")
			hj, ok := w.(http.Hijacker)
			if key == "" || !ok {
				http.Error(w, "not a websocket", http.StatusBadRequest)
				return
			}
			c, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
				base64.StdEncoding.EncodeToString(sum[:]))
			rw.Write([]byte{0x81, 0x02, 'h', 'i'})
			rw.Flush()
			buf := make([]byte, 64)
			c.Read(buf)
		case "/favicon.ico":
			http.NotFound(w, r)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, page)
		}
	})))
}

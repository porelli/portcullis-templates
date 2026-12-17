// DIAGNOSTIC (not for main): a Traefik-like TLS server on 127.0.0.1:8443.
// One wildcard certificate for *.repro.test, HTTP/2 + HTTP/1.1, and an
// OPTIONAL client certificate (tls.VerifyClientCertIfGiven, Traefik's
// VerifyClientCertIfGiven). It logs, per request, which TLS connection
// carried it, so pooling across hosts is visible, and answers a WebSocket
// upgrade on /ws (HTTP/1.1 only: Go's server never enables extended CONNECT).
package main

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
)

type ctxKey struct{}

var nextConn atomic.Int64

const page = `<!doctype html><title>loading</title><script>
const target = new URLSearchParams(location.search).get("ws") || location.host;
const ws = new WebSocket("wss://" + target + "/ws");
ws.onmessage = () => { document.title = "ws-open"; };
ws.onerror = () => { document.title = "ws-error"; };
ws.onclose = (e) => { if (document.title === "loading") document.title = "ws-closed-" + e.code; };
</script>`

func main() {
	dir := os.Args[1]
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(dir + "/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	pool.AppendCertsFromPEM(ca)
	srv := &http.Server{
		Addr: "127.0.0.1:8443",
		TLSConfig: &tls.Config{
			ClientAuth: tls.VerifyClientCertIfGiven,
			ClientCAs:  pool,
			MinVersion: tls.VersionTLS12,
		},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ctxKey{}, nextConn.Add(1))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cert := "no-cert"
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				cert = "cert=" + r.TLS.PeerCertificates[0].Subject.CommonName
			}
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			fmt.Printf("REQ conn=%d sni=%s host=%s proto=%s %s path=%s\n",
				r.Context().Value(ctxKey{}), sni, r.Host, r.Proto, cert, r.URL.Path)
			switch r.URL.Path {
			case "/ws":
				key := r.Header.Get("Sec-WebSocket-Key")
				hj, ok := w.(http.Hijacker)
				if key == "" || !ok {
					http.Error(w, "websocket over HTTP/1.1 only", http.StatusBadRequest)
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
		}),
	}
	srv.SetKeepAlivesEnabled(true)
	log.Print("listening")
	log.Fatal(srv.ListenAndServeTLS(dir+"/srv.crt", dir+"/srv.key"))
}

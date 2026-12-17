"""TLS server on 127.0.0.1:8443 that REQUESTS an optional client certificate
(like Traefik's VerifyClientCertIfGiven), serves a page at / and answers a
WebSocket upgrade at /ws (handshake only, then one text frame)."""
import base64, hashlib, socket, ssl, sys, threading

d = sys.argv[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(d + "/srv.crt", d + "/srv.key")
ctx.verify_mode = ssl.CERT_OPTIONAL
ctx.load_verify_locations(d + "/ca.crt")
ctx.set_alpn_protocols(["http/1.1"])
PAGE = b"<html><body>ok</body></html>"


def handle(c):
    try:
        s = ctx.wrap_socket(c, server_side=True)
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = s.recv(4096)
            if not chunk:
                return
            req += chunk
        head = req.decode("latin1")
        line = head.split("\r\n")[0]
        print("REQ", line, flush=True)
        if line.startswith("GET /ws"):
            key = [h.split(":", 1)[1].strip() for h in head.split("\r\n") if h.lower().startswith("sec-websocket-key:")][0]
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            s.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
            s.sendall(b"\x81\x02hi")
            s.recv(1024)
        else:
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(PAGE)).encode() + b"\r\nConnection: close\r\n\r\n" + PAGE)
        s.close()
    except Exception as e:  # noqa: BLE001
        print("ERR", type(e).__name__, e, flush=True)


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 8443))
srv.listen(16)
print("listening", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()

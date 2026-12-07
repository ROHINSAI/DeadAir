#!/usr/bin/env python3
"""TCP -> TLS relay for the lab proxy's hop to the SBC.

Kamailio 5.7's own TLS client fails the handshake against Asterisk with OpenSSL 3, so the proxy
sends SIP over plain TCP to this relay on 127.0.0.1, and the relay carries it to the SBC over TLS.
On the wire between proxy host and SBC, SIP is TLS, as WhatsApp's is. One TLS connection per
incoming TCP connection; bytes are copied both ways unchanged.
"""
import socket
import ssl
import sys
import threading

LISTEN = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5062)
TARGET = (sys.argv[2] if len(sys.argv) > 2 else "172.30.1.20", int(sys.argv[3]) if len(sys.argv) > 3 else 5061)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE   # lab only: the SBC's certificate is self-signed


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def handle(c):
    try:
        t = ctx.wrap_socket(socket.create_connection(TARGET, timeout=5))
        t.settimeout(None)
    except OSError as e:
        print(f"tls_relay: cannot reach {TARGET}: {e}", flush=True)
        c.close()
        return
    threading.Thread(target=pipe, args=(c, t), daemon=True).start()
    pipe(t, c)


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(16)
print(f"tls_relay: {LISTEN[0]}:{LISTEN[1]} -> TLS {TARGET[0]}:{TARGET[1]}", flush=True)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()

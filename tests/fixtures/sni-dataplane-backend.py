"""NAS-62 data-plane e2e fixture backend (transparent + PROXY dual mode).
Always invoked as `python3 <this file>` (never exec'd: no shebang).

Listens on 0.0.0.0:443 with a test certificate. The destination address
decides the mode (same split the proxy renders):
- connections to --transparent-ip: plain TLS (transparent path). The
  logged peer IP must equal the real client IP: that is the read-back
  that proves `usesrc clientip` survived to the backend.
- connections to --portal-ip: PROXY protocol v2 header first. A direct
  connection without the header is refused: backends in PROXY mode only
  accept proxy-presented clients.

Only fully handshaked sessions are logged; HAProxy health-check probes
(bare TCP connects) are closed silently without a log line.
"""

import argparse
import socket
import ssl
import sys

PP2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed during PROXY header")
        buf += chunk
    return buf


def parse_proxy_v2(conn):
    head = recv_exact(conn, 16)
    if head[:12] != PP2_SIG or head[12] != 0x21:
        raise ValueError("not a PROXY v2 TCP header")
    length = int.from_bytes(head[14:16], "big")
    addr = recv_exact(conn, length)
    fam = head[13]
    if fam == 0x11 and length >= 12:  # TCP over IPv4
        src = ".".join(str(b) for b in addr[0:4])
        return src
    if fam == 0x21 and length >= 36:  # TCP over IPv6
        src = ":".join(f"{int.from_bytes(addr[i:i + 2], 'big'):x}" for i in range(0, 32, 2))
        return src
    raise ValueError("unsupported PROXY address family")


def handle(raw, ctx, transparent_ip, portal_ip, emit):
    try:
        peer = raw.getpeername()[0]
    except OSError:
        return
    try:
        dst = raw.getsockname()[0]
    except OSError:
        return
    claimed = "-"
    try:
        if dst == portal_ip:
            claimed = parse_proxy_v2(raw)
        tls = ctx.wrap_socket(raw, server_side=True)
    except (ValueError, ConnectionError, ssl.SSLError, OSError):
        try:
            raw.close()
        except OSError:
            pass
        print(f"REFUSED dst={dst} peer={peer}", flush=True)
        return
    with tls:
        try:
            data = tls.recv(4096)
        except (ssl.SSLError, OSError):
            return
        path = "/"
        try:
            line = data.decode("latin1").split("\r\n")[0]
            parts = line.split(" ")
            if len(parts) >= 2 and parts[0] in ("GET", "POST", "HEAD"):
                path = parts[1]
        except (UnicodeDecodeError, IndexError):
            pass
        print(f"CONN dst={dst} peer={peer} proxied={claimed}", flush=True)
        emit(f"CONN dst={dst} peer={peer} proxied={claimed}\n")
        if path == "/hold":
            import select

            # Hold the session open (up to 60s) but notice peer departure:
            # each second the TLS socket is polled for readability, and an
            # empty read (client FIN) or a read error (RST) ends the hold
            # quietly, so killing the client ends the backend leg promptly
            # and the proxy session drains instead of lingering until the
            # full hold expires. An unconditional sleep would model a
            # backend that ignores peer close and would keep scur pinned
            # for the whole hold. Select on the TLS socket, never the raw
            # one: wrap_socket detaches it (fileno -1), and SSLSocket
            # rejects MSG_PEEK, so a pending-guarded plain recv it is.
            for _ in range(60):
                r, _, _ = select.select([tls], [], [], 1.0)
                if not r or tls.pending():
                    continue
                try:
                    if tls.recv(1) == b"":
                        return
                except (ssl.SSLError, OSError):
                    return
        try:
            body = f"ok {dst}".encode()
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        except (ssl.SSLError, OSError):
            pass


def main():
    import threading

    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--transparent-ip", required=True)
    ap.add_argument("--portal-ip", required=True)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 443))
    srv.listen(128)
    print("backend listening on 0.0.0.0:443", flush=True)
    lock = threading.Lock()

    def emit(line):
        with lock, open(args.log, "a") as log:
            log.write(line)

    def serve(raw):
        try:
            handle(raw, ctx, args.transparent_ip, args.portal_ip, emit)
        except (ssl.SSLError, OSError) as exc:  # never let one connection kill the fixture
            print(f"ERROR {exc}", flush=True)

    while True:
        try:
            raw, _ = srv.accept()
        except OSError:
            continue
        t = threading.Thread(target=serve, args=(raw,), daemon=True)
        t.start()


if __name__ == "__main__":
    sys.exit(main())

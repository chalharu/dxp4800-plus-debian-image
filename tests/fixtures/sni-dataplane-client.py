"""NAS-62 data-plane e2e client and stats helper.
Always invoked as `python3 <this file>` (never exec'd: no shebang).

Modes:
  connect  --ip IP --sni NAME --ca CERT [--hold PATH] : full TLS verify
             (hostname + chain) through the proxy, GET PATH, print body.
             Exit 0 on HTTP 200, non-zero otherwise (handshake failure,
             verification failure, non-200).
  raw      --ip IP : bare TCP connect, send garbage, expect the proxy to
             close (no-SNI default deny). Exit 0 when the peer closes or
             resets, non-zero when it stays open.
  stats    --socket PATH --server NAME : query `show stat` on the HAProxy
             stats socket and print the scur of the backend server row
             matching NAME (0 when absent).
"""

import argparse
import socket
import ssl
import sys


def mode_connect(args):
    ctx = ssl.create_default_context(cafile=args.ca)
    raw = socket.create_connection((args.ip, 443), timeout=10)
    with ctx.wrap_socket(raw, server_hostname=args.sni) as tls:
        tls.sendall(
            f"GET {args.hold} HTTP/1.1\r\nHost: {args.sni}\r\nConnection: close\r\n\r\n".encode()
        )
        data = b""
        while True:
            try:
                chunk = tls.recv(65536)
            except (ssl.SSLError, OSError):
                break
            if not chunk:
                break
            data += chunk
    text = data.decode("latin1", "replace")
    if "200 OK" not in text:
        print(f"unexpected response: {text[:200]!r}")
        return 1
    print(text.split("\r\n\r\n", 1)[-1][:80])
    return 0


def mode_raw(args):
    raw = socket.create_connection((args.ip, 443), timeout=10)
    raw.settimeout(10)
    try:
        raw.sendall(b"GET / HTTP/1.0\r\n\r\n")
        data = raw.recv(4096)
        if data:
            print(f"peer stayed open: {data[:80]!r}")
            return 1
    except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError) as exc:
        print(f"closed as expected ({exc})")
        return 0
    print("closed as expected (empty read)")
    return 0


def mode_stats(args):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(args.socket)
    s.sendall(b"show stat\n")
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except (TimeoutError, OSError):
            break
        if not chunk:
            break
        data += chunk
    total = 0
    for line in data.decode("latin1", "replace").splitlines():
        cols = line.split(",")
        if len(cols) > 4 and cols[1] == args.server:
            try:
                total += int(cols[4])
            except ValueError:
                pass
    print(total)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("connect")
    c.add_argument("--ip", required=True)
    c.add_argument("--sni", required=True)
    c.add_argument("--ca", required=True)
    c.add_argument("--hold", default="/")
    r = sub.add_parser("raw")
    r.add_argument("--ip", required=True)
    s = sub.add_parser("stats")
    s.add_argument("--socket", required=True)
    s.add_argument("--server", required=True)
    args = ap.parse_args()
    if args.mode == "connect":
        return mode_connect(args)
    if args.mode == "raw":
        return mode_raw(args)
    return mode_stats(args)


if __name__ == "__main__":
    sys.exit(main())

"""Loopback-free TCP and UDP service probes for the isolated ADR 002 guest."""

import json
import selectors
import signal
import socket
import sys
import time

HOSTS = ["10.211.0.1", "fdab::1"]
CLIENTS = ["10.211.0.2", "fdab::2"]
PORT = 28150
EXTRA = PORT + 1
INTERNAL = 28152
PROXY6 = "fdff:26::1"
SO_COOKIE = getattr(socket, "SO_COOKIE", 57)  # Linux UAPI on the fixture architecture.


def socket_cookie(sock):
    return int.from_bytes(sock.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8), sys.byteorder)


def serve(mark_receive=False, mark_tcp=False):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    events = selectors.DefaultSelector()
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            listener = socket.socket(family, protocol)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((address, INTERNAL))
            if protocol == socket.SOCK_STREAM:
                listener.listen()
                if mark_tcp and family == socket.AF_INET:
                    print("listener", socket_cookie(listener), time.monotonic_ns(), flush=True)
            events.register(listener, selectors.EVENT_READ)
    print("ready", flush=True)
    deadline = time.monotonic() + 55
    while time.monotonic() < deadline:
        for key, _ in events.select(1):
            listener = key.fileobj
            if listener.type == socket.SOCK_STREAM:
                conn, peer = listener.accept()
                with conn:
                    if mark_tcp and listener.family == socket.AF_INET:
                        print("accept", time.monotonic_ns(), socket_cookie(listener),
                              socket_cookie(conn), *conn.getsockname(), *peer, flush=True)
                    conn.settimeout(2)
                    try:
                        data = conn.recv(32)
                        conn.sendall(data)
                    except OSError as error:
                        print("tcp error", error.errno, flush=True)
                    print("tcp", peer[0], flush=True)
            else:
                data, peer = listener.recvfrom(32)
                print("observed", peer[0], flush=True)
                if peer[0] not in (*CLIENTS, PROXY6) or data != b"ok":
                    raise RuntimeError("Unexpected peer")
                if mark_receive and listener.family == socket.AF_INET:
                    received = time.monotonic_ns()
                    cookie = socket_cookie(listener)
                    print("recvfrom", cookie, received, peer[0], peer[1], flush=True)
                for addr, dest in [
                    (peer[0], peer[1]),
                    (CLIENTS[int(listener.family == socket.AF_INET6)], EXTRA),
                ]:
                    try:
                        listener.sendto(data, (addr, dest))
                        status = "sent"
                    except OSError as error:
                        status = error.errno
                    print("udp", addr, dest, status, flush=True)


def probe():
    results = []
    for address, source in zip(HOSTS, CLIENTS, strict=True):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as extra:
            extra.bind((source, EXTRA))
            extra.settimeout(0.5)
            for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(family, protocol) as client:
                    client.settimeout(2)
                    client.bind((source, 0))
                    stage = "connect"
                    try:
                        client.connect((address, PORT))
                        stage = "response"
                        client.sendall(b"ok")
                        results.append(
                            "reply" if client.recv(32) == b"ok" else "unexpected"
                        )
                    except TimeoutError:
                        results.append(f"{stage} timeout")
            try:
                results.append("extra" if extra.recv(32) == b"ok" else "unexpected")
            except TimeoutError:
                results.append("absent")
    print(json.dumps(results), flush=True)


if __name__ == "__main__":
    if sys.argv[1] in ("serve", "serve-shadow", "serve-tcp"):
        serve(mark_receive=sys.argv[1] == "serve-shadow", mark_tcp=sys.argv[1] == "serve-tcp")
    else:
        probe()

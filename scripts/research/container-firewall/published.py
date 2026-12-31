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
EDGE = "172.27.0.70"
APP = "172.27.0.80"
APP_PORT = 28153
ALTERNATE = "198.51.100.2"


def socket_cookie(sock):
    return int.from_bytes(sock.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8), sys.byteorder)


def tcp_request(address, port, source=None, *, timeout=2):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        if source is not None:
            conn.bind((source, 0))
        cookie = socket_cookie(conn)
        stage = "connect"
        try:
            conn.connect((address, port))
            stage = "response"
            conn.sendall(b"ok")
            reply = conn.recv(2, socket.MSG_WAITALL)
            return ("reply" if reply == b"ok" else "unexpected"), cookie
        except TimeoutError:
            return f"{stage} timeout", cookie


def listen(address, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen()
    return listener


def serve_active_receiver():
    with selectors.DefaultSelector() as events, listen(CLIENTS[0], EXTRA) as client, listen(ALTERNATE, EXTRA) as alternate:
        for listener in (client, alternate):
            events.register(listener, selectors.EVENT_READ)
        print("ready", flush=True)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            for key, _ in events.select(1):
                conn, _ = key.fileobj.accept()
                with conn:
                    conn.settimeout(2)
                    if conn.recv(2, socket.MSG_WAITALL) == b"ok":
                        conn.sendall(b"ok")


def serve_role(role):
    pending = []
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGUSR1, lambda *_: pending.append(CLIENTS[0]))
    signal.signal(signal.SIGUSR2, lambda *_: pending.append(ALTERNATE))
    edge = role in ("edge", "edge-reply")
    address, port = (EDGE, INTERNAL) if edge else (APP, APP_PORT)
    with selectors.DefaultSelector() as events, listen(address, port) as listener:
        events.register(listener, selectors.EVENT_READ)
        parent = socket_cookie(listener)
        print("listener", parent, time.monotonic_ns(), flush=True)
        print("ready", flush=True)
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline:
            if pending:
                destination = pending.pop(0)
                result, cookie = tcp_request(destination, EXTRA)
                print("active", destination, cookie, result, flush=True)
            for _ in events.select(0.1):
                conn, peer = listener.accept()
                with conn:
                    print("accept", time.monotonic_ns(), parent, socket_cookie(conn),
                          *conn.getsockname(), *peer, flush=True)
                    conn.settimeout(2)
                    if conn.recv(2, socket.MSG_WAITALL) != b"ok":
                        continue
                    if role == "edge-reply":
                        if peer[0] != CLIENTS[0]:
                            continue
                        result, cookie = tcp_request(peer[0], EXTRA, EDGE, timeout=0.5)
                        print("during", cookie, result, flush=True)
                        if result != "connect timeout":
                            continue
                    if edge:
                        result, cookie = tcp_request(APP, APP_PORT, EDGE)
                        print("backend", cookie, result, flush=True)
                        if result != "reply":
                            continue
                    conn.sendall(b"ok")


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
    elif sys.argv[1] in ("edge", "edge-reply", "app"):
        serve_role(sys.argv[1])
    elif sys.argv[1] == "active-receiver":
        serve_active_receiver()
    elif sys.argv[1] == "edge-client":
        print(json.dumps(tcp_request(HOSTS[0], PORT, CLIENTS[0])), flush=True)
    elif sys.argv[1] == "edge-client-reply":
        print(json.dumps(tcp_request(HOSTS[0], PORT, CLIENTS[0], timeout=4)), flush=True)
    else:
        probe()

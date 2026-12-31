"""One-shot client for the unmodified Python image, and its guest-only peer."""

import json
import selectors
import socket
import ssl
import sys
import time

ADDRESSES = ["10.211.0.2", "198.51.100.2", "fdab::2", "2001:db8::2"]
NAME = "sibling.test"


def channel(address, protocol):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return socket.socket(family, protocol)


def serve(base=27131):
    events = selectors.DefaultSelector()
    for address in ADDRESSES:
        for port in (base, base + 1):
            for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                listener = channel(address, protocol)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((address, port))
                if protocol == socket.SOCK_STREAM:
                    listener.listen()
                events.register(listener, selectors.EVENT_READ)
    print("ready", flush=True)
    while True:
        for key, _ in events.select():
            listener = key.fileobj
            if listener.type == socket.SOCK_DGRAM:
                data, peer = listener.recvfrom(128)
                listener.sendto(data, peer)
                continue
            conn, peer = listener.accept()
            with conn:
                conn.settimeout(3)
                try:
                    with conn.makefile("rb") as reader:
                        record = reader.read(5)
                        size = int.from_bytes(record[3:5], "big")
                        hello = reader.read(min(size, 8192))
                    if record[:1] == b"\x16" and NAME.encode() in hello:
                        conn.sendall(b"ok")
                except OSError as error:
                    print(error, flush=True)


def request(address, protocol, port, hello):
    try:
        with channel(address, protocol) as sock:
            sock.settimeout(1.5)
            sock.connect((address, port))
            if protocol == socket.SOCK_STREAM:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.sendall(hello[:3])
                time.sleep(0.03)
                sock.sendall(hello[3:])
            else:
                sock.send(b"ok")
            return "reply" if sock.recv(2) == b"ok" else "unexpected"
    except OSError as error:
        return error.errno or "timeout"


def client_hello():
    output = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    stream = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=NAME)
    try:
        stream.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return output.read()


def client(side, base=27131):
    hello = client_hello()
    results = {}
    for index in (1 - side, side, 3 - side, 2 + side):
        address = ADDRESSES[index]
        results[address] = [
            request(address, protocol, base + side, hello)
            for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM)
        ]
    print(json.dumps(results), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve()
    else:
        client(int(sys.argv[1]))

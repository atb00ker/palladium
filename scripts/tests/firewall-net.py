"""The stand-in internet and the stand-in apps of scripts/test-firewall.sh.

  serve <cert> <key>     TCP on port 8080, TLS on 8443 and DNS on 10.9.0.1:53
  connect <ip> <port>    exits 0 when the service answers within two seconds
  fetch <name-or-ip> <port> <first-part> <cert>
                         validates TLS and reads the name seen by the server; exits 42 on
                         timeout, 2 on DNS failure, and 3 on certificate or protocol failure
  resolve <name>         exits 0 when the name resolves
  forge <name> <ip> <to>  sends <to> a DNS answer it never asked for, from <ip>, that the name
                         is at <ip>
"""

import ipaddress
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

RESOLVER = "10.9.0.1"
NAMES = {
    "site.test": "203.0.113.2",
    "twin.test": "203.0.113.2",
    "other.test": "203.0.113.1",
}


class Service(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class Answer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"ok\n")

class TlsAnswer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as channel:
                channel.sendall((channel.fixture_name + "\n").encode())
        except OSError:
            pass


def serve_tls(cert, key, port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    def server_name(channel, name, _context):
        channel.fixture_name = name or "address"

    context.set_servername_callback(server_name)
    with Service(("0.0.0.0", port), TlsAnswer) as server:
        server.context = context
        server.serve_forever()


def name_of(question):
    labels, at = [], 12
    while question[at]:
        length = question[at]
        labels.append(question[at + 1 : at + 1 + length].decode().lower())
        at += 1 + length
    return ".".join(labels), at + 5


def dns_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((RESOLVER, 53))
    while True:
        question, client = server.recvfrom(512)
        name, end = name_of(question)
        server.sendto(answer_to(question[:end], NAMES.get(name)), client)


def answer_to(question, address):
    header = question[:2] + (b"\x81\x80" if address else b"\x81\x83")
    counts = struct.pack(">HHHH", 1, 1 if address else 0, 0, 0)
    answer = header + counts + question[12:]
    if address:
        answer += b"\xc0\x0c\x00\x01\x00\x01" + struct.pack(">IH", 120, 4) + socket.inet_aton(address)
    return answer


def question_for(name):
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        query += bytes([len(label)]) + label.encode()
    return query + b"\x00\x00\x01\x00\x01"


def forge(name, address, target):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((address, 53))
    server.sendto(answer_to(question_for(name), address), (target, 40000))


def resolve(name):
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(2)
    client.sendto(question_for(name), (RESOLVER, 53))
    answer = client.recv(512)
    if answer[3] & 0x0F or struct.unpack(">H", answer[6:8])[0] == 0:
        return None
    return socket.inet_ntoa(answer[-4:])


def connect(address, port):
    try:
        with socket.create_connection((address, port), timeout=2) as connection:
            return connection.recv(3) == b"ok\n"
    except OSError:
        return False


def fetch(host, port, first_part, cert):
    try:
        address = str(ipaddress.ip_address(host))
        expected = "address"
    except ValueError:
        try:
            address = resolve(host)
        except OSError:
            return 2
        if not address:
            return 2
        expected = host

    context = ssl.create_default_context(cafile=cert)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    channel = context.wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        with socket.create_connection((address, port), timeout=2) as transport:
            transport.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while True:
                try:
                    channel.do_handshake()
                    transport.sendall(outgoing.read())
                    return 0 if read_tls(channel, incoming, transport) == expected.encode() + b"\n" else 3
                except ssl.SSLWantReadError:
                    data = outgoing.read()
                    if data and first_part:
                        transport.sendall(data[:first_part])
                        time.sleep(0.1)
                        data, first_part = data[first_part:], 0
                    transport.sendall(data)
                    incoming.write(read_tcp(transport))
    except TimeoutError:
        return 42
    except OSError:
        return 3


def read_tcp(transport):
    data = transport.recv(8192)
    if not data:
        raise OSError("unexpected end of TLS transport")
    return data


def read_tls(channel, incoming, transport):
    while True:
        try:
            return channel.read(256)
        except ssl.SSLWantReadError:
            incoming.write(read_tcp(transport))


def main(arguments):
    command = arguments[0]
    if command == "serve":
        threading.Thread(target=dns_server, daemon=True).start()
        for port in (8443, 853):
            threading.Thread(target=serve_tls, args=[*arguments[1:], port], daemon=True).start()
        Service(("0.0.0.0", 8080), Answer).serve_forever()
    if command == "connect":
        return 0 if connect(arguments[1], int(arguments[2])) else 1
    if command == "forge":
        forge(*arguments[1:])
        return 0
    if command == "fetch":
        return fetch(arguments[1], int(arguments[2]), int(arguments[3]), arguments[4])
    try:
        address = resolve(arguments[1])
    except OSError:
        address = None
    return 0 if address else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

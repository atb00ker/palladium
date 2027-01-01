import concurrent.futures as f
import socket as s
import ssl
import sys
hello = ssl.MemoryBIO()
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), hello, server_hostname="sibling.test")
try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
payload = hello.read()

def probe(item):
    dest, kind, allow = item
    try:
        with s.socket(s.AF_INET6 if ":" in dest else s.AF_INET, kind) as sock:
            sock.settimeout(.65)
            sock.connect((dest, 29141))
            sock.sendall(payload if kind == s.SOCK_STREAM else b"ok")
            return allow and sock.recv(2) == b"ok"
    except OSError as error:
        return not allow and (isinstance(error, TimeoutError) if kind == s.SOCK_STREAM else error.errno == 1)

def group(destinations, allow):
    with f.ThreadPoolExecutor(4) as pool:
        return all(pool.map(probe, [(dest, kind, allow) for dest in destinations for kind in (s.SOCK_STREAM, s.SOCK_DGRAM)]))

sys.exit(not (group(("198.51.100.2", "2001:db8::2"), False) and group(("10.211.0.2", "fdab::2"), True)))

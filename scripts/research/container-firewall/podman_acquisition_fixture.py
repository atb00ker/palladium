"""Produce one protected acquisition receipt in an isolated Podman test guest."""

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import io
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tarfile
import tempfile
from threading import Thread

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYERS = {"application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip"}
LIMIT = 64 * 1024 * 1024
REPOSITORY = "palladium-lab/named"
REGISTRY_PATH = f"/v2/{REPOSITORY}"
OWNER = 1141


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob_path(identifier):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", identifier), "Invalid OCI digest")
    return "blobs/sha256/" + identifier.removeprefix("sha256:")


def fetch(connection, path, identifier, limit, content_type=None):
    connection.request("GET", path)
    with connection.getresponse() as response:
        length = int(response.getheader("Content-Length", "0"))
        require(response.status == 200 and 0 < length <= limit, "Unexpected registry response")
        require(content_type is None or response.getheader("Content-Type") == content_type,
                "Unexpected registry media type")
        data = response.read(length + 1)
        require(len(data) == length and digest(data) == identifier, "Registry digest mismatch")
        return data


def verified_archive(connection, identifier, destination):
    blob_path(identifier)
    raw = fetch(connection, f"{REGISTRY_PATH}/manifests/{identifier}", identifier, 1024 * 1024, MANIFEST)
    manifest = json.loads(raw)
    config, layers = manifest["config"], manifest["layers"]
    require(manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST
            and config["mediaType"] == CONFIG and 0 < len(layers) <= 8
            and all(layer["mediaType"] in LAYERS for layer in layers), "Unsupported fixture manifest")
    remaining = LIMIT - len(raw)
    with tarfile.open(destination, "x") as archive:
        def add(name, data):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

        add("oci-layout", encode({"imageLayoutVersion": "1.0.0"}))
        add("index.json", encode({"schemaVersion": 2, "manifests": [{
            "mediaType": MANIFEST, "size": len(raw), "digest": identifier,
            "annotations": {"org.opencontainers.image.ref.name": "localhost/palladium-lab/import:v1"},
        }]}))
        add(blob_path(identifier), raw)
        seen = {identifier}
        for entry in (config, *layers):
            blob, size = entry["digest"], entry["size"]
            name = blob_path(blob)
            require(blob not in seen and not entry.get("urls") and type(size) is int
                    and 0 < size <= remaining, "Unsupported fixture blob")
            data = fetch(connection, f"{REGISTRY_PATH}/blobs/{blob}", blob, size)
            require(len(data) == size, "Registry descriptor size mismatch")
            if entry is config:
                platform = json.loads(data)
                require(platform["os"] == "linux" and platform["architecture"] == "amd64",
                        "Unexpected fixture image platform")
            add(name, data)
            seen.add(blob)
            remaining -= size
    return config["digest"].removeprefix("sha256:")


def synthetic_image(source):
    require(0 < source.stat().st_size < LIMIT, "Unexpected fixture archive size")
    with tarfile.open(source, "r") as archive:
        members = {}
        for member in archive:
            name = member.name.removeprefix("./")
            require(name not in members, "Duplicate fixture archive entry")
            members[name] = member

        def read(name):
            member = members[name]
            require(member.isfile() and 0 < member.size <= LIMIT, "Unexpected fixture archive entry")
            with archive.extractfile(member) as contents:
                return contents.read()

        def blob(entry):
            data = read(blob_path(entry["digest"]))
            require(len(data) == entry["size"] and digest(data) == entry["digest"],
                    "Fixture source archive digest mismatch")
            return data

        entry, = json.loads(read("index.json"))["manifests"]
        manifest = json.loads(blob(entry))
        config = json.loads(blob(manifest["config"]))
        # Give the verified import a distinct image identity while keeping its workload settings.
        config = encode(config | {"created": "2020-01-02T00:00:00Z"})
        config_digest = digest(config)
        manifest["config"] |= {"digest": config_digest, "size": len(config)}
        return encode(manifest), {config_digest: config} | {
            entry["digest"]: blob(entry) for entry in manifest["layers"]
        }


def serve_registry(stack, raw, blobs, trust):
    routes = {f"{REGISTRY_PATH}/manifests/{digest(raw)}": (raw, MANIFEST)}
    routes.update({f"{REGISTRY_PATH}/blobs/{key}": (value, "application/octet-stream")
                   for key, value in blobs.items()})

    class Registry(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path not in routes:
                self.send_error(404)
                return
            data, media = routes[self.path]
            self.send_response(200)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Registry)
    stack.callback(server.server_close)
    server.socket = trust.wrap_socket(server.socket, server_side=True)
    Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_port


@dataclass(frozen=True)
class Acquisition:
    repository: str
    image_id: str
    manifest_digest: str
    manifest: bytes = b""
    config: bytes = b""

    def approved_setup(self, approval):
        request = json.loads(approval)
        setup = request["setup"]
        require(request["version"] == 1 and setup["uid"] == OWNER
                and setup["image_id"] == self.image_id and request["image_digest"] == self.manifest_digest,
                "Approval does not match the verified acquisition")
        return setup

    def record(self, approval):
        setup = self.approved_setup(approval)
        return encode({
            "version": 1, "repository": self.repository, "owner_uid": OWNER,
            "instance": setup["instance"], "image_id": self.image_id,
            "manifest_digest": self.manifest_digest,
            "approval_sha256": list(hashlib.sha256(approval).digest()),
        })

    def publish(self, directory, approval):
        raw = self.record(approval)
        publish_private(directory, (("podman-acquisition.json", raw),))
        return list(hashlib.sha256(raw).digest())

    def stage_origin(self, directory, approval):
        self.approved_setup(approval)
        self.stage_documents(directory, OWNER, {
            "version": 1, "repository": self.repository,
            "approval_sha256": list(hashlib.sha256(approval).digest()),
        })

    def stage_rootful_origin(self, directory, subject, approval_sha256):
        require(re.fullmatch(r"[a-f0-9]{64}", subject)
                and isinstance(approval_sha256, bytes) and len(approval_sha256) == 32,
                "Invalid rootful subject or approval")
        self.stage_documents(directory, subject, {
            "version": 1, "repository": self.repository, "manifest_digest": self.manifest_digest,
            "approval_sha256": list(approval_sha256),
        })

    def stage_documents(self, directory, prefix, authority):
        require(digest(self.manifest) == self.manifest_digest
                and digest(self.config) == f"sha256:{self.image_id}", "Unverified origin documents")
        publish_private(directory, (
            ("podman-origin-manifest.json", self.manifest),
            ("podman-origin-config.json", self.config),
            ("podman-origin.json", encode(authority)),
        ), prefix=prefix)


def publish_private(directory, files, *, prefix=OWNER):
    require_fixture()
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(parent)
        require(metadata.st_uid == 0 and stat.S_IMODE(metadata.st_mode) == 0o700,
                "Unsafe acquisition directory")
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        for name, raw in files:
            descriptor = os.open(f"{prefix}.{name}", flags, 0o600, dir_fd=parent)
            with os.fdopen(descriptor, "w+b") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
                file.seek(0)
                require(file.read() == raw, "Acquisition evidence readback mismatch")
        os.fsync(parent)
    finally:
        os.close(parent)


def require_fixture():
    require(os.geteuid() == 0 and set(os.listdir("/sys/class/net")) == {"lo"},
            "Run only as root in a disposable guest with no external network")


def acquire(owner):
    require_fixture()
    require(owner.pw_uid == OWNER, "Unexpected fixture owner")
    owners = importlib.import_module("rootless-owners")
    require(not owners.podman(owner, "images", "--quiet", "--no-trunc"), "Fixture store must be empty")
    with tempfile.TemporaryDirectory(prefix="pd137-acquisition-", dir="/var/lib") as directory, ExitStack() as stack:
        sandbox = Path(directory)
        original, archive = sandbox / "original.tar", sandbox / "verified.tar"
        owners.run("podman", "save", "--format=oci-archive", "--output", str(original), owners.IMAGE)
        raw, blobs = synthetic_image(original)
        identifier = digest(raw)
        key, cert = sandbox / "key.pem", sandbox / "cert.pem"
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)],
                       cwd="/", env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
        server_trust = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_trust.load_cert_chain(cert, key)
        port = serve_registry(stack, raw, blobs, server_trust)
        trust = ssl.create_default_context(cafile=str(cert))
        connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=trust)
        stack.callback(connection.close)
        image_id = verified_archive(connection, identifier, archive)
        with tarfile.open(archive, "r") as verified_archive_file:
            with verified_archive_file.extractfile(blob_path(identifier)) as manifest_file:
                manifest = manifest_file.read()
            with verified_archive_file.extractfile(blob_path(f"sha256:{image_id}")) as config_file:
                config = config_file.read()
        require(image_id != owners.IMAGE, "Fixture image ID did not change")
        sandbox.chmod(0o711)
        archive.chmod(0o444)
        owners.podman(owner, "load", "--input", str(archive), timeout=55)
        verified, = json.loads(owners.podman(owner, "image", "inspect", image_id))
        images = owners.podman(owner, "images", "--quiet", "--no-trunc").splitlines()
        require(verified["Id"] == image_id and verified["Digest"] == identifier
                and [item.removeprefix("sha256:") for item in images] == [image_id],
                "Imported image does not match the verified archive")
    return Acquisition(f"127.0.0.1:{port}/{REPOSITORY}", image_id, identifier, manifest, config)

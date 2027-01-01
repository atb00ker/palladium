"""Exercise the checked-in Podman acquisition fixture without a guest."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import podman_acquisition_fixture as fixture


class Registry:
    def __init__(self, entries):
        self.entries = entries

    def request(self, verb, path):
        assert verb == "GET"
        self.path = path

    def getresponse(self):
        data, media = self.entries[self.path]

        class Response(io.BytesIO):
            status = 200

            def getheader(self, name, default=None):
                return {"Content-Length": str(len(data)), "Content-Type": media}.get(name, default)

        return Response(data)


class PodmanAcquisitionTest(unittest.TestCase):
    def setUp(self):
        self.config = fixture.encode({"os": "linux", "architecture": "amd64"})
        self.config_digest = fixture.digest(self.config)
        self.layer = b"fixture layer"
        self.layer_digest = fixture.digest(self.layer)
        self.manifest = {
            "schemaVersion": 2,
            "mediaType": fixture.MANIFEST,
            "config": {"mediaType": fixture.CONFIG, "digest": self.config_digest, "size": len(self.config)},
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": self.layer_digest,
                "size": len(self.layer),
            }],
        }

    def archive(self, path, layer):
        raw = fixture.encode(self.manifest)
        identifier = fixture.digest(raw)
        url = fixture.REGISTRY_PATH
        registry = Registry({
            f"{url}/manifests/{identifier}": (raw, fixture.MANIFEST),
            f"{url}/blobs/{self.config_digest}": (self.config, "application/octet-stream"),
            f"{url}/blobs/{self.layer_digest}": (layer, "application/octet-stream"),
        })
        return fixture.verified_archive(registry, identifier, path)

    def test_preserves_raw_verified_manifest_config_and_layer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "verified.tar"
            self.assertEqual(self.archive(path, self.layer), self.config_digest.removeprefix("sha256:"))
            with tarfile.open(path) as archive:
                for data in (fixture.encode(self.manifest), self.config, self.layer):
                    with archive.extractfile(fixture.blob_path(fixture.digest(data))) as entry:
                        self.assertEqual(entry.read(), data)

    def test_refuses_modified_layer_and_unverified_external_descriptors(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                self.archive(Path(directory) / "tampered.tar", self.layer[::-1])
            self.manifest["layers"][0]["urls"] = ["https://example.invalid/layer"]
            with self.assertRaisesRegex(RuntimeError, "Unsupported fixture blob"):
                self.archive(Path(directory) / "external.tar", self.layer)

    def test_receipt_binds_the_exact_approval_and_acquired_image(self):
        image = self.config_digest.removeprefix("sha256:")
        manifest = fixture.digest(fixture.encode(self.manifest))
        source = fixture.Acquisition("127.0.0.1:44444/palladium-lab/named", image, manifest)
        approval = {
            "version": 1,
            "setup": {"uid": fixture.OWNER, "instance": "fixture", "image_id": image},
            "image_digest": manifest,
        }
        raw = json.dumps(approval, indent=2).encode()
        record = json.loads(source.record(raw))
        self.assertEqual(record["approval_sha256"], list(hashlib.sha256(raw).digest()))
        self.assertEqual(record["repository"], source.repository)
        self.assertEqual(record["instance"], "fixture")
        for key, value in (("image_digest", self.layer_digest), ("version", 2)):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "does not match"):
                source.record(fixture.encode(approval | {key: value}))
        for key, value in (("image_id", "0" * 64), ("uid", fixture.OWNER + 1)):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "does not match"):
                source.record(fixture.encode(approval | {"setup": approval["setup"] | {key: value}}))

    def test_stages_exact_origin_documents_before_the_authority_record(self):
        manifest = fixture.encode(self.manifest)
        source = fixture.Acquisition(
            "127.0.0.1:44444/palladium-lab/named",
            self.config_digest.removeprefix("sha256:"), fixture.digest(manifest),
            manifest, self.config,
        )
        raw = fixture.encode({
            "version": 1,
            "setup": {"uid": fixture.OWNER, "instance": "fixture", "image_id": source.image_id},
            "image_digest": source.manifest_digest,
        })
        with patch.object(fixture, "publish_private") as publish:
            source.stage_origin(Path("plans"), raw)
        _, entries = publish.call_args.args
        self.assertEqual(entries[:2], (("podman-origin-manifest.json", manifest),
                                       ("podman-origin-config.json", self.config)))
        name, authority = entries[2]
        self.assertEqual(name, "podman-origin.json")
        self.assertEqual(json.loads(authority), {
            "version": 1, "repository": source.repository,
            "approval_sha256": list(hashlib.sha256(raw).digest()),
        })


if __name__ == "__main__":
    unittest.main()

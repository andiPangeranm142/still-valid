"""Release attestation reproducibility and seal-version guarantees."""
import hashlib
import inspect
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import attestation
import core

KEY = bytes(range(32))
AAD = core.packet_aad(0)


class SealVersionTest(unittest.TestCase):
    def test_new_seals_are_always_v2_aead(self):
        for _ in range(20):
            blob = core.encrypt_packet(KEY, b"packet body", AAD)
            self.assertEqual(blob["v"], 2)
            self.assertEqual(blob["alg"], "ChaCha20-Poly1305")
            self.assertNotIn("mac", blob)

    def test_encrypt_has_no_version_parameter(self):
        params = inspect.signature(core.encrypt_packet).parameters
        self.assertNotIn("v", params)
        self.assertNotIn("version", params)
        self.assertNotIn("alg", params)

    def test_v2_relabeled_v1_is_refused(self):
        blob = core.encrypt_packet(KEY, b"packet body", AAD)
        blob["v"] = 1
        with self.assertRaises(ValueError):
            core.decrypt_packet(KEY, blob, AAD)

    def test_v1_relabeled_v2_is_refused(self):
        # Build a genuine legacy v1 blob the old way, then relabel.
        import base64
        import hmac as hmac_mod
        nonce = b"\x01" * 16
        plain = b"legacy body"
        stream = core._keystream(KEY, nonce, len(plain))
        ct = bytes(a ^ b for a, b in zip(plain, stream))
        mac = hmac_mod.new(KEY, b"still-valid-v1" + AAD + nonce + ct,
                           hashlib.sha256).hexdigest()
        blob = {"v": 1, "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ct).decode(), "mac": mac}
        self.assertEqual(core.decrypt_packet(KEY, blob, AAD), plain)
        blob["v"] = 2
        with self.assertRaises(ValueError):
            core.decrypt_packet(KEY, blob, AAD)

    def test_unknown_version_refused(self):
        blob = core.encrypt_packet(KEY, b"x", AAD)
        for v in (0, 3, "2", None):
            bad = dict(blob, v=v)
            with self.assertRaises(ValueError):
                core.decrypt_packet(KEY, bad, AAD)


class AttestationTest(unittest.TestCase):
    def test_record_is_complete_and_reproducible(self):
        rec = attestation.attestation()
        self.assertTrue(rec["release_id"].startswith("sv-"))
        self.assertEqual(rec["attested_source_commit"],
                         rec["source_commit"])
        self.assertIn("artifact SHA-256", rec["identity_note"])
        self.assertEqual(len(rec["dependency_lockfile_sha256"]), 64)
        self.assertEqual(len(rec["build_artifact"]["sha256"]), 64)
        self.assertEqual(
            [d["sprite"] for d in rec["deployments"]],
            ["still-valid-demo", "still-valid-recipient",
             "still-valid-worker"])
        # Recompute independently: same source, same hash.
        self.assertEqual(rec["build_artifact"]["sha256"],
                         attestation.artifact_sha256())
        lock = open(os.path.join(attestation.ROOT,
                                 "requirements.lock"), "rb").read()
        self.assertEqual(rec["dependency_lockfile_sha256"],
                         hashlib.sha256(lock).hexdigest())
        self.assertIn("cryptography==51.0.1", lock.decode())

    def test_evidence_bundle_matches_anchor(self):
        path = os.path.join(attestation.ROOT, "docs", "evidence",
                            "EVIDENCE_BUNDLE.json")
        with open(path) as fh:
            bundle = json.load(fh)
        anchor_path = os.path.join(attestation.ROOT, "docs",
                                   "evidence", "ANCHOR.json")
        with open(anchor_path) as fh:
            anchor = json.load(fh)
        self.assertEqual(bundle["manifest"]["root"],
                         anchor["manifest_root"])
        self.assertEqual(bundle["manifest"]["sha256"],
                         anchor["manifest"]["sha256"])
        self.assertEqual(
            [p["sha256"] for p in bundle["ciphertext_objects"]],
            [p["sha256"] for p in anchor["packets"]])
        self.assertEqual(len(bundle["outside_authorization_cases"]), 5)


if __name__ == "__main__":
    unittest.main()

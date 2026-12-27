"""Public evidence surface: hashes match, no plaintext leaks."""
import hashlib
import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core import encrypt_packet, packet_aad
from evidence import collect_evidence

KEY = bytes(range(32))


def fake_box():
    packets, files, packet_files = [], {}, []
    for i in range(3):
        plaintext = json.dumps(
            {"tier_index": i, "items": [{"title": f"T{i}",
                                          "body": f"secret body {i}"}]},
            sort_keys=True).encode()
        blob = encrypt_packet(KEY, plaintext, packet_aad(i))
        payload = json.dumps(
            {"product": "Still Valid", "synthetic": True, "tier_index": i,
             "packet": blob}, indent=2, sort_keys=True).encode()
        digest = hashlib.sha256(payload).hexdigest()
        name = f"sealed-packet-tier{i}-{digest[:12]}.json"
        fid = f"packet-{i}"
        files[fid] = payload
        packets.append({"id": fid, "name": name, "size": len(payload),
                        "modified_at": "2026-12-27T18:00:00Z"})
        packet_files.append({"tier_index": i, "file_name": name,
                             "file_id": fid, "sha256": digest})
    manifest = {"root_hash": "a" * 64, "sealed_at_iso": "2026-12-27T18:00:00Z",
                "tiers": [{"tier_index": i, "name": f"Tier {i}",
                           "recipient": "Trusted person (synthetic)",
                           "silence_hours": 72, "cooling_off_hours": 24,
                           "items": [{"title": f"T{i}",
                                      "item_hash": "b" * 64,
                                      "chain_hash": "c" * 64}]}
                          for i in range(3)]}
    doc = json.dumps({"synthetic": True, "manifest": manifest,
                      "packet_files": packet_files,
                      "audit_valid": True,
                      "checkpoint": {"manifest_root": "a" * 64}},
                     indent=2, sort_keys=True).encode()
    files["manifest-1"] = doc
    entries = packets + [{"id": "manifest-1",
                          "name": "sealed-manifest-0123456789ab.json",
                          "size": len(doc),
                          "modified_at": "2026-12-27T18:01:00Z"}]
    return entries, files


class TestEvidence(unittest.TestCase):
    def test_summary_hashes_match_and_no_plaintext(self):
        entries, files = fake_box()
        summary, raw_files = collect_evidence(
            entries, files.__getitem__, lambda m: True,
            lambda i: i == 0, "2026-12-28T00:00:00Z")
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["manifest"]["hash_chain_valid"])
        self.assertEqual(summary["manifest"]["sha256"],
                         hashlib.sha256(files["manifest-1"]).hexdigest())
        self.assertEqual([t["released"] for t in summary["tiers"]],
                         [True, False, False])
        for t in summary["tiers"]:
            p = t["packet_file"]
            self.assertTrue(p["sha256_matches_manifest"])
            self.assertEqual(p["encryption"], "ChaCha20-Poly1305")
            self.assertGreater(p["ciphertext_bytes"], 0)
            name, raw = raw_files[f"tier{t['tier_index']}"]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), p["sha256"])
        blob = json.dumps(summary)
        self.assertNotIn("secret body", blob)
        for name, raw in raw_files.values():
            self.assertNotIn(b"secret body", raw)

    def test_missing_manifest_is_an_error_not_fake_proof(self):
        summary, files = collect_evidence([], lambda fid: b"",
                                          lambda m: True, lambda i: False,
                                          "2026-12-28T00:00:00Z")
        self.assertFalse(summary["ok"])
        self.assertEqual(files, {})


class _Worker(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = json.dumps({"ok": True, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestGatewayEvidenceProxy(unittest.TestCase):
    def test_gateway_proxies_evidence_and_serves_page(self):
        worker = ThreadingHTTPServer(("127.0.0.1", 0), _Worker)
        threading.Thread(target=worker.serve_forever, daemon=True).start()
        import gateway
        gateway.WORKER = f"http://127.0.0.1:{worker.server_port}"
        gw = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        threading.Thread(target=gw.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{gw.server_port}"
            with urllib.request.urlopen(base + "/api/evidence") as resp:
                self.assertEqual(json.loads(resp.read())["path"], "/evidence")
            with urllib.request.urlopen(
                    base + "/api/evidence/packet/0") as resp:
                self.assertEqual(json.loads(resp.read())["path"],
                                 "/evidence/packet/0")
            with urllib.request.urlopen(base + "/evidence") as resp:
                page = resp.read().decode()
            self.assertIn("Check the proof yourself", page)
            self.assertIn("Verify hashes in my browser", page)
        finally:
            gw.shutdown()
            worker.shutdown()


if __name__ == "__main__":
    unittest.main()

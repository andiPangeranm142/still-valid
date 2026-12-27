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
                        "sha1": hashlib.sha1(payload).hexdigest(),
                        "created_at": "2026-12-27T18:00:00Z",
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
                          "sha1": hashlib.sha1(doc).hexdigest(),
                          "created_at": "2026-12-27T18:01:00Z",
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
        self.assertTrue(summary["manifest"]["sha1_matches_box"])
        self.assertTrue(all(t["packet_file"]["sha1_matches_box"]
                            for t in summary["tiers"]))
        self.assertEqual(summary["box_folder"]["folder_id"],
                         "451413191051")
        self.assertEqual(
            summary["box_folder"]["shared_link"],
            "https://app.box.com/s/a5ux7b5is8s8ibm0plva16tdat3b4ygt")
        self.assertIn("view-only",
                      summary["box_folder"]["shared_link_status"])
        self.assertIn("no password",
                      summary["box_folder"]["shared_link_status"])
        identity = summary["release_identity"]
        self.assertEqual(identity["deploy_release_id"],
                         summary["release"]["deploy_release_id"])
        self.assertEqual(identity["attestation_release_id"],
                         summary["attestation"]["release_id"])
        self.assertIn("Two ids, one artifact",
                      identity["why_two_ids"])
        self.assertIn("evidence-only commit",
                      identity["why_two_ids"])
        blob = json.dumps(summary)
        self.assertNotIn("secret body", blob)
        for name, raw in raw_files.values():
            self.assertNotIn(b"secret body", raw)

    def test_anchor_deployment_refusals_and_sealed_fallback(self):
        entries, files = fake_box()
        # Manifest without sealed_at_iso: fall back to Box timestamps.
        doc = json.loads(files["manifest-1"])
        del doc["manifest"]["sealed_at_iso"]
        files["manifest-1"] = json.dumps(doc, indent=2,
                                         sort_keys=True).encode()
        anchor = {
            "product": "Still Valid", "synthetic": True,
            "note": "anchor note",
            "anchored_at_iso": "2026-12-27T18:52:57Z",
            "timezone": "UTC",
            "manifest_root": "a" * 64,
            "manifest": {
                "file_name": "sealed-manifest-0123456789ab.json",
                "box_file_id": "manifest-1",
                "sha256": hashlib.sha256(files["manifest-1"]).hexdigest(),
                "size_bytes": len(files["manifest-1"])},
            "packets": [{"tier_index": i,
                         "file_name": next(
                             e["name"] for e in entries
                             if e["id"] == f"packet-{i}"),
                         "box_file_id": f"packet-{i}",
                         "sha256": hashlib.sha256(
                             files[f"packet-{i}"]).hexdigest(),
                         "size_bytes": len(files[f"packet-{i}"]),
                         "released_at_anchor": i == 0,
                         "packet_instance_id": f"pkt-{i}",
                         "aad_binding": "tier and packet instance"}
                        for i in range(3)],
            "evidence_url": "https://example.invalid/evidence",
            "anchor_commit": "c" * 40,
            "anchor_commit_at_iso": "2026-12-27T18:54:07Z",
            "anchor_commit_url": "https://example.invalid/commit",
            "anchor_history": "https://example.invalid/commits",
        }
        audit = [{"at_iso": "2026-12-27T18:30:00Z",
                  "kind": "retrieval_refused_unreleased",
                  "detail": {"tier_index": 1, "box_touched": False},
                  "hash": "d" * 64},
                 {"at_iso": "2026-12-27T18:31:00Z",
                  "kind": "recipient_code_refused",
                  "detail": {"tier_index": 0, "box_touched": False},
                  "hash": "e" * 64}]
        summary, _ = collect_evidence(
            entries, files.__getitem__, lambda m: True,
            lambda i: i == 0, "2026-12-28T00:00:00Z",
            audit_entries=audit, audit_valid=True, anchor=anchor)
        self.assertEqual(summary["manifest"]["sealed_at_iso"],
                         "2026-12-27T18:01:00Z")
        self.assertEqual(summary["manifest"]["sealed_at_source"],
                         "Box object timestamp")
        self.assertTrue(summary["anchor"]["root_matches_live"])
        self.assertTrue(summary["anchor"]["packets_match_live"])
        self.assertTrue(
            summary["anchor"]["manifest_sha256_matches_live"])
        # The anchor is published in full, verifiable without GitHub.
        block = summary["anchor"]
        self.assertEqual(block["anchored_at_iso"],
                         "2026-12-27T18:52:57Z")
        self.assertEqual(block["manifest_root"], "a" * 64)
        self.assertEqual(block["live_manifest_root"], "a" * 64)
        self.assertEqual(block["anchor_commit"], "c" * 40)
        self.assertEqual(block["anchor_commit_url"],
                         "https://example.invalid/commit")
        self.assertTrue(block["all_match_live"])
        am = block["manifest"]
        self.assertEqual(am["sha256"], am["live_sha256"])
        self.assertTrue(am["matches_live"])
        self.assertTrue(am["file_name_matches_live"])
        self.assertTrue(am["box_file_id_matches_live"])
        self.assertTrue(am["size_bytes_matches_live"])
        self.assertEqual(len(block["packets"]), 3)
        for p in block["packets"]:
            self.assertEqual(p["sha256"], p["live_sha256"])
            self.assertTrue(p["matches_live"])
            self.assertTrue(p["sha256_matches_live"])
            self.assertTrue(p["file_name_matches_live"])
            self.assertTrue(p["box_file_id_matches_live"])
            self.assertTrue(p["size_bytes_matches_live"])
            self.assertEqual(p["aad_binding"],
                             "tier and packet instance")
        sprites = {s["name"]: s
                   for s in summary["deployment"]["sprites"]}
        self.assertTrue(sprites["still-valid-worker"]["box_connector"])
        self.assertFalse(sprites["still-valid-recipient"]["box_connector"])
        self.assertFalse(sprites["still-valid-recipient"]["packet_key"])
        self.assertEqual(
            summary["deployment"]["service_grant"]["id"],
            "still-valid-recipient-retrieve")
        events = summary["retrieval_audit"]["recent_events"]
        self.assertEqual([e["box_touched"] for e in events],
                         [False, False])
        self.assertNotIn("secret body", json.dumps(summary))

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
            self.assertIn("Evidence API (JSON)", page)
            self.assertIn("Who can reach Box", page)
            self.assertIn("Refusals before Box", page)
            self.assertIn("See it in Box", page)
            self.assertIn("Public anchor, shown in full", page)
            self.assertIn("Manifest root (anchored)", page)
            self.assertIn("vs public anchor", page)
            self.assertIn("GitHub is optional", page)
            self.assertIn("Packet instance", page)
            self.assertIn("AAD binding", page)
            self.assertIn("Stay on master", page)
            self.assertIn("cd still-valid", page)
            self.assertIn("two ids, one artifact", page)
            self.assertIn("Deploy id", page)
            self.assertIn("Attested source commit", page)
            self.assertIn("Same build artifact", page)
            with urllib.request.urlopen(base + "/") as resp:
                home = resp.read().decode()
            self.assertIn('type="password"', home)
            self.assertIn("Show code", home)
        finally:
            gw.shutdown()
            worker.shutdown()


if __name__ == "__main__":
    unittest.main()

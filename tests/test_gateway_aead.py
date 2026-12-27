import base64
import hashlib
import hmac
import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core import (encrypt_packet, decrypt_packet, packet_aad,
                  new_packet_instance_id)


class TestAead(unittest.TestCase):
    def test_v2_chacha_poly1305_unique_nonce(self):
        key = bytes(range(32))
        a = encrypt_packet(key, b"body", packet_aad(0))
        b = encrypt_packet(key, b"body", packet_aad(0))
        self.assertEqual(a["alg"], "ChaCha20-Poly1305")
        self.assertEqual(a["v"], 2)
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])
        self.assertEqual(decrypt_packet(key, a, packet_aad(0)), b"body")
        with self.assertRaises(ValueError):
            decrypt_packet(key, a, packet_aad(1))
        # AAD is unique per packet instance, not only per tier: the
        # same tier under another instance identity must not open,
        # and neither must the tier-only legacy AAD.
        inst_a, inst_b = new_packet_instance_id(), new_packet_instance_id()
        self.assertNotEqual(inst_a, inst_b)
        sealed = encrypt_packet(key, b"body", packet_aad(0, inst_a))
        self.assertEqual(
            decrypt_packet(key, sealed, packet_aad(0, inst_a)), b"body")
        for wrong in (packet_aad(0, inst_b), packet_aad(1, inst_a),
                      packet_aad(0)):
            with self.assertRaises(ValueError):
                decrypt_packet(key, sealed, wrong)

    def test_legacy_v1_still_decrypts(self):
        key = bytes(range(32))
        nonce = bytes(range(16))
        plain = b"old packet"
        stream = hmac.new(key, nonce + (0).to_bytes(8, "big"),
                          hashlib.sha256).digest()
        ct = bytes(x ^ y for x, y in zip(plain, stream))
        mac = hmac.new(key, b"still-valid-v1" + b"tier:0" + nonce + ct,
                       hashlib.sha256).hexdigest()
        blob = {"v": 1, "alg": "HMAC-SHA256-CTR+EtM",
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ct).decode(), "mac": mac}
        self.assertEqual(decrypt_packet(key, blob, packet_aad(0)), plain)


class _Worker(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(
            int(self.headers.get("Content-Length") or 0)))
        ok = body.get("recipient_code") == "right"
        payload = json.dumps({"ok": ok, "echo": body}).encode()
        self.send_response(200 if ok else 403)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestGateway(unittest.TestCase):
    def test_gateway_forwards_only_retrieval(self):
        worker = ThreadingHTTPServer(("127.0.0.1", 0), _Worker)
        threading.Thread(target=worker.serve_forever, daemon=True).start()
        import gateway
        gateway.WORKER = f"http://127.0.0.1:{worker.server_port}"
        gw = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        threading.Thread(target=gw.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{gw.server_port}/api/retrieve",
                data=json.dumps({"tier_index": 0,
                                 "recipient_code": "right",
                                 "extra": "dropped"}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read())
            self.assertTrue(data["ok"])
            self.assertNotIn("extra", data["echo"])
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{gw.server_port}/api/health") as resp:
                health = json.loads(resp.read())
            self.assertFalse(health["box_access"])
            self.assertFalse(health["packet_key"])
        finally:
            gw.shutdown()
            worker.shutdown()


if __name__ == "__main__":
    unittest.main()

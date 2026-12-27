"""Still Valid HTTP service. One codebase, two modes:

- demo   (still-valid-demo):   public, synthetic labeled data, no Box access.
- worker (still-valid-worker): private, only Sprite on the Box connector
  policy; seals the packet manifest into Box and runs the daily tick.

Environment: STILL_VALID_MODE=demo|worker, STILL_VALID_DB=path, PORT=8080.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core import StillValid, simulate

MODE = os.environ.get("STILL_VALID_MODE", "demo")
DB = os.environ.get("STILL_VALID_DB", "/home/sprite/still-valid.db")
PORT = int(os.environ.get("PORT", "8080"))
STATIC = Path(__file__).parent / "static"
LOCK = threading.Lock()
SV = StillValid(DB, synthetic=(MODE == "demo"),
                presence_phrase_hash=os.environ.get("STILL_VALID_PHRASE_SHA256") or None)


def box_seal() -> dict:
    """Worker only: write the sealed manifest + audit proof into Box and
    read it back, verifying the hash. Synthetic manifest in this build;
    no real packet contents leave the Sprite before a tier releases."""
    if MODE != "worker":
        return {"ok": False, "error": "Box sealing runs only on the private worker Sprite"}
    from box_client import BoxGateway, discover_gateway
    disc = discover_gateway()
    if disc["match"] != "connected":
        return {"ok": False, "error": f"Box connector match is {disc['match']!r}, not connected"}
    box = BoxGateway(disc["gateway_base_url"])
    root = box.list_folder("0")
    still = next((e for e in root.get("entries", [])
                  if e.get("type") == "folder" and e.get("name") == "Still Valid"), None)
    if not still:
        return {"ok": False, "error": "Still Valid folder not found in Box root"}
    children = box.list_folder(still["id"]).get("entries", [])
    packets = next((e for e in children
                    if e.get("type") == "folder" and e.get("name") in ("Sealed Packets", "Claim Packets")), None)
    inbox = next((e for e in children
                  if e.get("type") == "folder" and e.get("name") == "Inbox"), None)
    manifest = SV.manifest()
    payload = json.dumps({
        "product": "Still Valid", "synthetic": True,
        "note": "Synthetic sealed-packet manifest. Contents stay sealed until a tier releases.",
        "manifest": manifest,
        "timezone": "UTC",
        "audit_valid": SV.verify_audit(),
        "sealed_from": "still-valid-worker",
    }, indent=2, sort_keys=True).encode()
    digest = hashlib.sha256(payload).hexdigest()
    name = f"sealed-manifest-{digest[:12]}.json"
    existing = box.list_folder(packets["id"]).get("entries", []) if packets else []
    found = next((e for e in existing if e.get("name") == name), None)
    if found:
        file_id, uploaded = found["id"], False
    else:
        up = box.upload(packets["id"], name, payload)
        file_id, uploaded = up["entries"][0]["id"], True
    back = box.download(file_id)
    readback_ok = hashlib.sha256(back).hexdigest() == digest
    return {"ok": readback_ok, "uploaded": uploaded, "file_name": name,
            "file_id": file_id, "sha256": digest, "readback_verified": readback_ok,
            "manifest_root": manifest["root_hash"],
            "folders": {"still_valid": still["id"],
                        "inbox": inbox["id"] if inbox else None,
                        "claim_packets": packets["id"] if packets else None},
            "connector": disc["display_name"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body: bytes, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode())

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = self.path.split("?")[0]
        try:
            with LOCK:
                if path == "/api/health":
                    return self._json(200, {"ok": True, "mode": MODE,
                                            "synthetic": MODE == "demo"})
                if path == "/api/state":
                    SV.tick()
                    st = SV.status()
                    st["mode"] = MODE
                    st["checkin_requires_phrase"] = MODE != "demo"
                    st["audit"] = SV.audit_log()[-12:]
                    return self._json(200, st)
                if path == "/api/challenge":
                    return self._json(200, {"nonce": SV.issue_challenge()})
                if path == "/api/manifest":
                    return self._json(200, {"manifest": SV.manifest(),
                                            "valid": SV.verify_manifest()})
                if path == "/api/audit":
                    return self._json(200, {"entries": SV.audit_log(),
                                            "valid": SV.verify_audit()})
            if path in ("/", "/index.html"):
                return self._send(200, (STATIC / "index.html").read_bytes(),
                                  "text/html; charset=utf-8")
            if path == "/app.js":
                return self._send(200, (STATIC / "app.js").read_bytes(),
                                  "text/javascript; charset=utf-8")
            if path == "/style.css":
                return self._send(200, (STATIC / "style.css").read_bytes(),
                                  "text/css; charset=utf-8")
            return self._json(404, {"ok": False, "error": "not found"})
        except Exception as e:  # surface, never fake success
            return self._json(500, {"ok": False, "error": str(e)})

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            body = self._body()
            with LOCK:
                if path == "/api/checkin":
                    res = SV.checkin(body.get("nonce", ""), body.get("phrase", ""),
                                     client_at=body.get("client_at"))
                    return self._json(200 if res["ok"] else 400, res)
                if path == "/api/simulate":
                    days = body.get("days") or [1, 3, 7, 30]
                    checkins = tuple(body.get("checkin_days") or [])
                    return self._json(200, simulate(SV.policy, tuple(days), checkins))
                if path == "/api/policy":
                    if MODE != "demo":
                        return self._json(403, {"ok": False, "error":
                            "policy editing is disabled on the worker in this build"})
                    manifest = SV.update_policy(body["policy"])
                    return self._json(200, {"ok": True,
                                            "root_hash": manifest["root_hash"]})
                if path == "/api/box/seal":
                    res = box_seal()
                    return self._json(200 if res.get("ok") else 502, res)
                if path == "/api/tamper-demo":
                    # Demo only: mutate a copy of the manifest to prove the
                    # chain catches it. Real state is untouched.
                    if MODE != "demo":
                        return self._json(403, {"ok": False, "error": "demo only"})
                    m = json.loads(json.dumps(SV.manifest()))
                    m["tiers"][0]["items"][0]["item_hash"] = "f" * 64
                    return self._json(200, {"tampered_manifest_valid":
                                            SV.verify_manifest(m),
                                            "real_manifest_valid": SV.verify_manifest()})
            return self._json(404, {"ok": False, "error": "not found"})
        except Exception as e:
            return self._json(500, {"ok": False, "error": str(e)})


if __name__ == "__main__":
    print(f"Still Valid mode={MODE} db={DB} port={PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

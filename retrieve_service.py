"""Worker internal retrieve service. Retrieval and public proof only.

Registered on still-valid-worker as the `retrieve` service, reachable
only through the Sprites service grant held by the recipient gateway.
It shares the worker environment (packet key, recipient code hashes)
and Box access, and exposes two things: recipient retrieval, and the
read-only evidence surface (manifest chain and Box ciphertext objects,
hashes and raw ciphertext files, never plaintext). No check-in, no
policy, no seal, no state.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("STILL_VALID_MODE", "worker")
from app import box_retrieve, box_evidence, box_evidence_file  # noqa: E402

PORT = int(os.environ.get("RETRIEVE_PORT", "8081"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode())

    def do_GET(self):
        path = self.path.split("?")[0]
        try:
            if path == "/health":
                return self._json(200, {"ok": True, "service": "retrieve"})
            if path == "/evidence":
                res = box_evidence()
                return self._json(200 if res.get("ok") else 502, res)
            kind = None
            if path == "/evidence/manifest":
                kind = "manifest"
            elif path.startswith("/evidence/packet/"):
                kind = "tier" + path.rsplit("/", 1)[-1]
            if kind:
                got = box_evidence_file(kind)
                if isinstance(got, dict):
                    return self._json(502, got)
                name, raw = got
                return self._send(200, raw, "application/json", {
                    "Content-Disposition": f'attachment; filename="{name}"'})
            return self._json(404, {"ok": False, "error": "not found"})
        except Exception as e:
            return self._json(500, {"ok": False, "error": str(e)})

    def do_POST(self):
        if self.path.split("?")[0] != "/retrieve":
            return self._json(404, {"ok": False, "error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10000:
                raise ValueError("body too large")
            body = json.loads(self.rfile.read(n) or b"{}")
            res = box_retrieve(int(body.get("tier_index", -1)),
                               str(body.get("recipient_code", "")))
            return self._json(200 if res.get("ok") else 403, res)
        except Exception as e:
            return self._json(500, {"ok": False, "error": str(e)})


if __name__ == "__main__":
    print(f"retrieve service port={PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

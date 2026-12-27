"""Worker internal retrieve service. One endpoint, nothing else.

Registered on still-valid-worker as the `retrieve` service, reachable
only through the Sprites service grant held by the recipient gateway.
It shares the worker environment (packet key, recipient code hashes)
and Box access, and exposes retrieval alone: no check-in, no policy,
no seal, no state.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("STILL_VALID_MODE", "worker")
from app import box_retrieve  # noqa: E402

PORT = int(os.environ.get("RETRIEVE_PORT", "8081"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/health":
            return self._send(200, {"ok": True, "service": "retrieve"})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/retrieve":
            return self._send(404, {"ok": False, "error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10000:
                raise ValueError("body too large")
            body = json.loads(self.rfile.read(n) or b"{}")
            res = box_retrieve(int(body.get("tier_index", -1)),
                               str(body.get("recipient_code", "")))
            return self._send(200 if res.get("ok") else 403, res)
        except Exception as e:
            return self._send(500, {"ok": False, "error": str(e)})


if __name__ == "__main__":
    print(f"retrieve service port={PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

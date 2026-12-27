"""External recipient gateway. Public, minimal, no secrets.

This Sprite has no Box connector access and no packet key. It serves one
page and forwards one request shape to the private worker's internal
`retrieve` service over the Sprites service grant. The worker stays the
only Box recipient and the only release authority; this gateway can ask,
it cannot decide.
"""
from __future__ import annotations

import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
WORKER = os.environ.get(
    "STILL_VALID_WORKER_INTERNAL_URL",
    "http://retrieve--still-valid-worker--default.sprite.internal").rstrip("/")

PAGE = b"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Still Valid recipient</title>
<style>
body{margin:0;background:#05070b;color:#ece5d8;font-family:Georgia,serif;
display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:30rem;padding:2rem}
h1{font-weight:normal;font-size:2rem;line-height:1.15}
p{color:#b8b0a0;line-height:1.5}
label{display:block;margin:1rem 0 .3rem;color:#b8b0a0}
select,input,button{width:100%;box-sizing:border-box;padding:.8rem;font-size:1rem;
background:#10131c;color:#ece5d8;border:1px solid #3a3f52;border-radius:.4rem}
button{margin-top:1.2rem;background:#a11f35;border:0;cursor:pointer}
pre{white-space:pre-wrap;background:#10131c;padding:1rem;border-radius:.4rem}
</style></head><body><main>
<h1>A packet was left for you.</h1>
<p>If its tier has released, your recipient code opens it here. No account,
no login. The code was given to you separately; this page never sees Box.</p>
<label for="tier">Tier</label>
<select id="tier"><option value="0">First call</option>
<option value="1">Sealed packet</option><option value="2">Full packet</option></select>
<label for="code">Recipient code</label>
<input id="code" autocomplete="off" spellcheck="false">
<button id="open">Open packet</button>
<pre id="out" aria-live="polite"></pre>
<script>
document.getElementById('open').onclick = async () => {
  const out = document.getElementById('out');
  out.textContent = 'Checking release and code...';
  const res = await fetch('/api/retrieve', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({tier_index:+document.getElementById('tier').value,
      recipient_code:document.getElementById('code').value.trim()})});
  const data = await res.json();
  out.textContent = data.ok
    ? data.packet.items.map(i => i.title + '\\n' + i.body).join('\\n\\n')
    : (data.error || 'Refused.');
};
</script></main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/index.html"):
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if self.path.split("?")[0] == "/api/health":
            return self._send(200, json.dumps(
                {"ok": True, "mode": "recipient-gateway",
                 "box_access": False, "packet_key": False}).encode())
        return self._send(404, b'{"ok":false,"error":"not found"}')

    def do_POST(self):
        if self.path.split("?")[0] != "/api/retrieve":
            return self._send(404, b'{"ok":false,"error":"not found"}')
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10000:
                raise ValueError("body too large")
            body = json.loads(self.rfile.read(n) or b"{}")
            payload = json.dumps({
                "tier_index": int(body.get("tier_index", -1)),
                "recipient_code": str(body.get("recipient_code", ""))}).encode()
            req = urllib.request.Request(
                WORKER + "/retrieve", data=payload, method="POST",
                headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=90) as resp:
                    return self._send(resp.status, resp.read())
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read())
        except Exception as e:
            return self._send(502, json.dumps(
                {"ok": False, "error": f"worker unreachable: {e}"}).encode())


if __name__ == "__main__":
    print(f"recipient gateway port={PORT} worker={WORKER}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

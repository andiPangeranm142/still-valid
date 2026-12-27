"""External recipient gateway. Public, minimal, no secrets.

This Sprite has no Box connector access and no packet key. It serves the
recipient page, the public evidence page, and forwards two request
shapes to the private worker's internal `retrieve` service over the
Sprites service grant: retrieval, and the read-only evidence surface
(manifest hash chain and Box ciphertext objects with their hashes and
raw ciphertext files). The worker stays the only Box recipient and the
only release authority; this gateway can ask, it cannot decide.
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

STYLE = """
body{margin:0;background:#05070b;color:#ece5d8;font-family:Georgia,serif;
display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:30rem;padding:2rem;width:100%;box-sizing:border-box}
h1{font-weight:normal;font-size:2rem;line-height:1.15}
p,li{color:#b8b0a0;line-height:1.5}
a{color:#e8c9a0}
label{display:block;margin:1rem 0 .3rem;color:#b8b0a0}
select,input,button{width:100%;box-sizing:border-box;padding:.8rem;font-size:1rem;
background:#10131c;color:#ece5d8;border:1px solid #3a3f52;border-radius:.4rem}
button{margin-top:1.2rem;background:#a11f35;border:0;cursor:pointer;color:#fff}
pre{white-space:pre-wrap;word-break:break-all;background:#10131c;
padding:1rem;border-radius:.4rem;font-size:.8rem}
.mono{font-family:ui-monospace,monospace;font-size:.78rem;word-break:break-all}
.card{border:1px solid #3a3f52;border-radius:.6rem;padding:1rem;margin:1rem 0}
.ok{color:#7fd6b8}.bad{color:#ff8f9d}
"""

PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>Still Valid recipient</title><style>" + STYLE + """</style></head>
<body><main>
<h1>A packet was left for you.</h1>
<p>If its tier has released, your recipient code opens it here. No account,
no login. The code was given to you separately; this page never sees Box.</p>
<label for="tier">Tier</label>
<select id="tier"><option value="0">First call</option>
<option value="1">Sealed packet</option><option value="2">Full packet</option></select>
<label for="code">Recipient code</label>
<input id="code" type="password" autocomplete="off" spellcheck="false">
<button id="toggle" type="button" style="background:#10131c;border:1px solid #3a3f52">Show code</button>
<button id="open">Open packet</button>
<pre id="out" aria-live="polite"></pre>
<p><a href="/evidence">Check the proof yourself</a>: the manifest hash
chain and the Box ciphertext objects, open to anyone, no code needed.</p>
<script>
document.getElementById('toggle').onclick = () => {
  const c = document.getElementById('code');
  const show = c.type === 'password';
  c.type = show ? 'text' : 'password';
  document.getElementById('toggle').textContent = show ? 'Hide code' : 'Show code';
};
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
      + '\\n\\nBox file: ' + data.file_name
      + '\\nFile SHA-256: ' + data.file_sha256
      + '\\nItem hashes: ' + data.item_hashes.join(', ')
      + '\\nManifest root: ' + data.manifest_root
      + '\\nCompare these with the evidence page.'
    : (data.error || 'Refused.');
};
</script></main></body></html>""").encode()

EVIDENCE_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                 "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                 "<title>Still Valid proof</title><style>" + STYLE + """</style></head>
<body><main style="max-width:44rem">
<h1>Check the proof yourself.</h1>
<p>These are the actual objects the private worker read back from Box:
the hash-chained manifest and one encrypted packet file per tier.
Every person and packet in this build is synthetic and labeled.
No plaintext, no key, and no recipient code appear here.
This gateway has no Box access; it asks the worker, which decides.</p>
<div id="out" aria-live="polite"><p>Reading Box objects...</p></div>
<button id="verify">Verify hashes in my browser</button>
<pre id="vout"></pre>
<p><a href="/">Open a released packet</a></p>
<script>
const esc = s => String(s ?? '').replace(/[&<>"]/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let evidence = null;
async function load() {
  const res = await fetch('/api/evidence');
  evidence = await res.json();
  const out = document.getElementById('out');
  if (!evidence.ok) { out.innerHTML = '<p class="bad">' +
    esc(evidence.error || 'Evidence unavailable.') + '</p>'; return; }
  const m = evidence.manifest;
  const a = evidence.anchor || {};
  const r = evidence.release || {};
  const at = evidence.attestation || {};
  const rid = evidence.release_identity || {};
  let html = '<div class="card"><h2>Release identity: two ids, one artifact</h2>'
    + '<p>Two release ids appear here and that alone is not a '
    + 'mismatch. The <strong>deploy id</strong> names git HEAD when '
    + 'the Sprites were bundled. The <strong>attestation id</strong> '
    + 'names the source commit whose bundled artifact files were '
    + 'tested and attested. They differ because the attestation '
    + 'record is committed in an evidence-only commit on top of '
    + 'the attested source commit, and the deploy is bundled from '
    + 'that later HEAD. That commit changes evidence records only, '
    + 'not the bundled source. The artifact SHA-256 match below '
    + 'is the deciding check: when it matches, both ids describe '
    + 'the same build artifact.</p>'
    + '<p class="mono">Deploy id ' + esc(rid.deploy_release_id || r.release_id || 'unrecorded')
    + '<br>Deploy commit ' + (r.commit_url
        ? '<a href="' + esc(r.commit_url) + '">' + esc(rid.deploy_commit || r.commit) + '</a>'
        : 'unrecorded')
    + '<br>Attestation id ' + esc(rid.attestation_release_id || at.release_id || 'unrecorded')
    + '<br>Attested source commit ' + esc(rid.attested_source_commit || at.source_commit || 'unrecorded')
    + '<br>Same build artifact: <strong>' + rid.same_build_artifact + '</strong>'
    + '<br>Encryption ' + esc(r.encryption || '')
    + ' · Tests ' + esc(r.tests)
    + '<br>Sprites ' + esc((r.sprites || []).join(', ')) + '</p>'
    + (at.build_artifact ? '<p class="mono">Attestation ' + esc(at.release_id)
      + '<br>Source commit ' + esc(at.source_commit)
      + '<br>Build artifact SHA-256 ' + esc(at.build_artifact.sha256)
      + '<br>Lockfile SHA-256 ' + esc(at.dependency_lockfile_sha256)
      + '<br>Live artifact matches record: <strong>'
      + at.live_artifact_matches_record + '</strong>'
      + '<br>Deployments ' + esc((at.deployments || []).map(d => d.sprite).join(', '))
      + '</p><p>Reproduce from a public clone. Stay on master: '
      + 'the attestation record is committed after the source '
      + 'commit it attests, so checking out the source commit '
      + 'shows the previous record, not this one. The artifact '
      + 'files are identical in both.</p>'
      + '<p class="mono">git clone '
      + 'https://github.com/andiPangeranm142/still-valid<br>'
      + 'cd still-valid<br>'
      + 'pip install -r requirements.lock<br>'
      + 'python3 docs/evidence/verify_evidence.py --live</p>'
      + '<p>To inspect the attested source itself: '
      + '<span class="mono">git show ' + esc(at.source_commit)
      + ':gateway.py</span></p>' : '')
    + '</div>'
    + '<div class="card"><h2>Summary</h2>'
    + '<p class="mono">Manifest root ' + esc(m.root_hash)
    + '<br>Sealed ' + esc(m.sealed_at_iso) + ' UTC (' + esc(m.sealed_at_source) + ')'
    + '<br>Hash chain valid: ' + m.hash_chain_valid + '</p>'
    + '<p><a href="/api/evidence">Evidence API (JSON)</a> | '
    + '<a href="/api/evidence/manifest">Download manifest file from Box</a></p>'
    + (a.anchored_at_iso ? '<p>Anchored ' + esc(a.anchored_at_iso)
      + ' UTC. Every anchored value is shown in full in the anchor '
      + 'card below, with its live value and match status. '
      + 'All match live: <strong>' + a.all_match_live
      + '</strong>.</p>' : '')
    + '</div>';
  if (a.anchored_at_iso) {
    const yn = v => v ? '<span class="ok">MATCH</span>'
      : '<span class="bad">MISMATCH</span>';
    const am = a.manifest || {};
    html += '<div class="card"><h2>Public anchor, shown in full</h2>'
      + '<p>' + esc(a.note) + '</p>'
      + '<p class="mono">Anchored at ' + esc(a.anchored_at_iso) + ' '
      + esc(a.timezone || 'UTC')
      + '<br>Anchor commit ' + esc(a.anchor_commit)
      + '<br>Commit time ' + esc(a.anchor_commit_at_iso) + ' UTC'
      + '<br>All anchored values match live: ' + yn(a.all_match_live)
      + '</p>'
      + '<p class="mono">Manifest root (anchored)<br>' + esc(a.manifest_root)
      + '<br>Manifest root (live)<br>' + esc(a.live_manifest_root)
      + '<br>Root: ' + yn(a.root_matches_live) + '</p>'
      + '<p class="mono">Manifest file (anchored) ' + esc(am.file_name)
      + '<br>Box file ID ' + esc(am.box_file_id)
      + '<br>' + am.size_bytes + ' bytes'
      + '<br>SHA-256 ' + esc(am.sha256)
      + '<br>Live SHA-256 ' + esc(am.live_sha256)
      + '<br>File name: ' + yn(am.file_name_matches_live)
      + ' | Box file ID: ' + yn(am.box_file_id_matches_live)
      + ' | SHA-256: ' + yn(am.sha256_matches_live)
      + ' | Size: ' + yn(am.size_bytes_matches_live)
      + '<br>Manifest overall: ' + yn(am.matches_live) + '</p>'
      + (a.packets || []).map(p => '<p class="mono">Tier '
        + p.tier_index + ' packet (anchored) ' + esc(p.file_name)
        + '<br>Box file ID ' + esc(p.box_file_id)
        + '<br>' + p.size_bytes + ' bytes, released at anchor: '
        + p.released_at_anchor + ', released now: ' + p.live_released
        + '<br>Packet instance ' + esc(p.packet_instance_id || 'not recorded')
        + '<br>Live packet instance ' + esc(p.live_packet_instance_id || 'not recorded')
        + '<br>AAD binding ' + esc(p.aad_binding || 'not recorded')
        + '<br>SHA-256 ' + esc(p.sha256)
        + '<br>Live SHA-256 ' + esc(p.live_sha256)
        + '<br>File name: ' + yn(p.file_name_matches_live)
        + ' | Box file ID: ' + yn(p.box_file_id_matches_live)
        + ' | SHA-256: ' + yn(p.sha256_matches_live)
        + ' | Size: ' + yn(p.size_bytes_matches_live)
        + '<br>Tier ' + p.tier_index + ' overall: '
        + yn(p.matches_live) + '</p>').join('')
      + '<p>You can verify every value above against the live cards '
      + 'and downloads on this page. GitHub is optional: '
      + '<a href="' + esc(a.anchor_commit_url) + '">anchor commit</a>'
      + ' | <a href="' + esc(a.anchor_file) + '">anchor file</a>'
      + ' | <a href="' + esc(a.anchor_history)
      + '">anchor commit history</a></p></div>';
  }
  html += '<div class="card"><h2>Manifest in Box</h2>'
    + '<p class="mono">' + esc(m.file_name) + '<br>Box file ID ' + esc(m.file_id)
    + '<br>' + m.size_bytes + ' bytes<br>SHA-256 ' + esc(m.sha256)
    + '<br>Box SHA-1 ' + esc(m.box_sha1) + ' matches bytes: '
    + m.sha1_matches_box + '</p></div>';
  const bf = evidence.box_folder || {};
  html += '<div class="card"><h2>See it in Box</h2>'
    + '<p class="mono">Folder ' + esc(bf.name) + ' (Box folder ID '
    + esc(bf.folder_id) + '), sealed objects in '
    + esc(bf.sealed_folder_name) + ' (' + esc(bf.sealed_folder_id)
    + ')</p><p>' + esc(bf.contents) + '</p>'
    + (bf.shared_link ? '<p>' + esc(bf.shared_link_status) + '</p>'
      + '<p><a href="' + esc(bf.shared_link)
      + '">Open the Box folder directly, no login</a>'
      + '<br><span class="mono">' + esc(bf.shared_link)
      + '</span></p>'
      : '<p>' + esc(bf.shared_link_status) + '</p>')
    + '<p><a href="' + esc(bf.metadata_export)
    + '">Box metadata export in the public repo</a></p></div>';
  for (const t of evidence.tiers) {
    const p = t.packet_file || {};
    html += '<div class="card"><h2>Tier ' + t.tier_index + ': ' + esc(t.name)
      + '</h2><p>Released: <strong>' + t.released + '</strong></p>'
      + '<p class="mono">Box object ' + esc(p.file_name)
      + '<br>Box file ID ' + esc(p.file_id)
      + '<br>' + p.size_bytes + ' bytes, ' + esc(p.encryption)
      + '<br>Packet instance ' + esc(p.packet_instance_id || 'not recorded')
      + '<br>AAD binding ' + esc(p.aad_binding || 'not recorded')
      + '<br>SHA-256 ' + esc(p.sha256)
      + '<br>Matches manifest: ' + p.sha256_matches_manifest
      + '<br>Box SHA-1 ' + esc(p.box_sha1) + ' matches bytes: '
      + p.sha1_matches_box + '</p>'
      + '<details><summary>Items and ciphertext preview</summary>'
      + t.items.map(i => '<p class="mono">' + esc(i.title)
        + '<br>item ' + esc(i.item_hash)
        + '<br>chain ' + esc(i.chain_hash) + '</p>').join('')
      + '<p class="mono">Ciphertext: ' + esc(p.ciphertext_preview) + '</p></details>'
      + '<p><a href="' + esc(p.download_path)
      + '">Download the exact ciphertext file from Box</a></p></div>';
  }
  const dep = evidence.deployment || {};
  const grant = dep.service_grant || {};
  html += '<div class="card"><h2>Who can reach Box</h2>'
    + (dep.sprites || []).map(s => '<p class="mono">' + esc(s.name)
      + ' | ' + esc(s.exposure) + ' | Box connector: ' + s.box_connector
      + ' | packet key: ' + s.packet_key + '<br>' + esc(s.role) + '</p>').join('')
    + '<p class="mono">Service grant ' + esc(grant.id) + ': '
    + esc((grant.source_labels_all || []).join(', ')) + ' to '
    + esc((grant.target_labels_all || []).join(', ')) + ', service '
    + esc(grant.service_name) + '</p>'
    + '<p>Inspect the deploy shape in the public repo: '
    + Object.entries(dep.inspect_in_repo || {}).map(([k, v]) =>
      '<a href="' + esc(v) + '">' + esc(k.replaceAll('_', ' ')) + '</a>')
      .join(' | ') + '</p>'
    + '<p>' + esc(dep.honest_limit) + '</p></div>';
  const ra = evidence.retrieval_audit || {};
  html += '<div class="card"><h2>Refusals before Box</h2>'
    + '<p>Audit chain valid: ' + ra.audit_chain_valid + '</p>'
    + (ra.recent_events || []).map(e => '<p class="mono">' + esc(e.at_iso)
      + ' UTC ' + esc(e.kind) + ' tier ' + e.tier_index
      + ' box_touched=' + e.box_touched + '</p>').join('')
    + '<p>' + esc(ra.meaning) + '</p></div>';
  html += '<div class="card"><h2>How to check</h2><ol>'
    + evidence.verify_yourself.map(s => '<li>' + esc(s) + '</li>').join('')
    + '</ol></div>';
  out.innerHTML = html;
}
async function sha256hex(buf) {
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, '0')).join('');
}
document.getElementById('verify').onclick = async () => {
  const vout = document.getElementById('vout');
  if (!evidence || !evidence.ok) { vout.textContent = 'Load evidence first.'; return; }
  vout.textContent = 'Hashing the Box files in your browser...';
  const lines = [];
  const check = async (label, path, expected) => {
    const buf = await (await fetch(path)).arrayBuffer();
    const got = await sha256hex(buf);
    lines.push((got === expected ? 'MATCH  ' : 'MISMATCH  ') + label
      + '\\n  browser SHA-256 ' + got + '\\n  declared        ' + expected);
  };
  await check('manifest file', '/api/evidence/manifest', evidence.manifest.sha256);
  for (const t of evidence.tiers) {
    await check('tier ' + t.tier_index + ' packet file',
      t.packet_file.download_path,
      t.packet_file.sha256_declared_in_manifest);
  }
  const a = evidence.anchor || {};
  if (a.manifest) {
    await check('manifest file vs public anchor',
      '/api/evidence/manifest', a.manifest.sha256);
    for (const p of a.packets || []) {
      await check('tier ' + p.tier_index + ' packet file vs public anchor',
        '/api/evidence/packet/' + p.tier_index, p.sha256);
    }
    lines.push((a.root_matches_live ? 'MATCH  ' : 'MISMATCH  ')
      + 'manifest root vs public anchor'
      + '\\n  anchored root ' + a.manifest_root
      + '\\n  live root     ' + a.live_manifest_root);
  }
  lines.push('Then retrieve a released tier on the recipient page and '
    + 'compare its item hashes and manifest root with the cards above.');
  vout.textContent = lines.join('\\n');
};
load();
</script></main></body></html>""").encode()


def _worker_get(path):
    req = urllib.request.Request(WORKER + path, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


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

    def do_GET(self):
        path = self.path.split("?")[0]
        try:
            if path in ("/", "/index.html"):
                return self._send(200, PAGE, "text/html; charset=utf-8")
            if path == "/evidence":
                return self._send(200, EVIDENCE_PAGE,
                                  "text/html; charset=utf-8")
            if path == "/api/health":
                return self._send(200, json.dumps(
                    {"ok": True, "mode": "recipient-gateway",
                     "box_access": False, "packet_key": False}).encode())
            if path == "/api/evidence" or path.startswith("/api/evidence/"):
                status, body, headers = _worker_get(
                    path.replace("/api/evidence", "/evidence", 1))
                extra = {}
                if headers.get("Content-Disposition"):
                    extra["Content-Disposition"] = \
                        headers["Content-Disposition"]
                return self._send(status, body,
                                  headers.get("Content-Type",
                                              "application/json"), extra)
            return self._send(404, b'{"ok":false,"error":"not found"}')
        except Exception as e:
            return self._send(502, json.dumps(
                {"ok": False, "error": f"worker unreachable: {e}"}).encode())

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

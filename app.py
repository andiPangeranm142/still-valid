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

from core import (StillValid, simulate, encrypt_packet, decrypt_packet,
                  phrase_hash, rehearsal_retrieve, packet_aad, canonical,
                  sha256_hex, iso_utc, new_packet_instance_id)

MODE = os.environ.get("STILL_VALID_MODE", "demo")
DB = os.environ.get("STILL_VALID_DB", "/home/sprite/still-valid.db")
PORT = int(os.environ.get("PORT", "8080"))
STATIC = Path(__file__).parent / "static"
LOCK = threading.Lock()
# Rehearsal results are deterministic for a given policy, so cache them:
# the first request computes, every later click is served from memory.
# This keeps the public rehearsal instant even on a cold Sprite.
_SIM_CACHE = {}
SV = StillValid(DB, synthetic=(MODE == "demo"),
                presence_phrase_hash=os.environ.get("STILL_VALID_PHRASE_SHA256") or None)


def _packet_key() -> bytes | None:
    raw = os.environ.get("STILL_VALID_PACKET_KEY_HEX") or ""
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        return None
    return key if len(key) >= 32 else None


def _box():
    """Return (box, packets_folder, inbox_folder, still_folder, disc) or error dict."""
    if MODE != "worker":
        return {"ok": False, "error": "Box access runs only on the private worker Sprite"}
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
    if not packets:
        return {"ok": False, "error": "packet folder not found in Box"}
    return box, packets, inbox, still, disc


def _upload_once(box, folder_id, name, payload: bytes):
    existing = box.list_folder(folder_id).get("entries", [])
    found = next((e for e in existing if e.get("name") == name), None)
    if found:
        return found["id"], False
    up = box.upload(folder_id, name, payload)
    return up["entries"][0]["id"], True


def box_seal() -> dict:
    """Worker only: encrypt every tier packet, store ciphertext in Box,
    store the hash-chained manifest in Box, read both back and verify.
    Box stores encrypted packet payloads alongside the hash-chained manifest. The packet key and
    the Box token never enter Box or the public demo."""
    got = _box()
    if isinstance(got, dict):
        return got
    box, packets, inbox, still, disc = got
    key = _packet_key()
    if key is None:
        return {"ok": False, "error": "packet key is not configured on the private worker"}
    manifest = SV.manifest()
    packet_files = []
    for i, tier in enumerate(SV.tiers()):
        plaintext = json.dumps(
            {"tier_index": i, "tier": tier.name, "recipient": tier.recipient,
             "synthetic": True, "items": tier.contents},
            sort_keys=True).encode()
        # Fresh instance identity per seal, bound into the AEAD
        # associated data with the tier. Public in the envelope; a
        # ciphertext moved to another instance or tier will not open.
        instance_id = new_packet_instance_id()
        blob = encrypt_packet(key, plaintext, packet_aad(i, instance_id))
        payload = json.dumps(
            {"product": "Still Valid", "synthetic": True, "tier_index": i,
             "tier": tier.name, "recipient": tier.recipient,
             "packet_instance_id": instance_id,
             "aad": "tier and packet instance, bound as AEAD "
                    "associated data",
             "note": "Encrypted sealed packet. Ciphertext only; the key stays on the private worker.",
             "packet": blob, "timezone": "UTC"},
            indent=2, sort_keys=True).encode()
        digest = hashlib.sha256(payload).hexdigest()
        name = f"sealed-packet-tier{i}-{digest[:12]}.json"
        file_id, uploaded = _upload_once(box, packets["id"], name, payload)
        back = box.download(file_id)
        if hashlib.sha256(back).hexdigest() != digest:
            return {"ok": False, "error": f"Box read-back hash mismatch for tier {i}"}
        # Prove the ciphertext in Box decrypts to the sealed contents.
        opened = json.loads(decrypt_packet(
            key, json.loads(back)["packet"], packet_aad(i, instance_id)))
        if opened["items"] != tier.contents:
            return {"ok": False, "error": f"Box packet decrypt mismatch for tier {i}"}
        packet_files.append({"tier_index": i, "file_name": name,
                             "file_id": file_id, "uploaded": uploaded,
                             "packet_instance_id": instance_id,
                             "sha256": digest, "readback_verified": True,
                             "decrypt_verified": True})
    payload = json.dumps({
        "product": "Still Valid", "synthetic": True,
        "note": "Sealed-packet manifest and proof. Packet ciphertext lives beside this file in Box; plaintext never does.",
        "manifest": manifest, "packet_files": packet_files,
        "timezone": "UTC", "audit_valid": SV.verify_audit(),
        "checkpoint": SV.checkpoint(),
        "sealed_from": "still-valid-worker",
    }, indent=2, sort_keys=True).encode()
    digest = hashlib.sha256(payload).hexdigest()
    name = f"sealed-manifest-{digest[:12]}.json"
    file_id, uploaded = _upload_once(box, packets["id"], name, payload)
    back = box.download(file_id)
    readback_ok = hashlib.sha256(back).hexdigest() == digest
    return {"ok": readback_ok, "uploaded": uploaded, "file_name": name,
            "file_id": file_id, "sha256": digest, "readback_verified": readback_ok,
            "manifest_root": manifest["root_hash"], "packet_files": packet_files,
            "box_custody": "encrypted packet ciphertext and manifest in Box",
            "folders": {"still_valid": still["id"],
                        "inbox": inbox["id"] if inbox else None,
                        "claim_packets": packets["id"]},
            "connector": disc["display_name"]}


def box_retrieve(tier_index: int, recipient_code: str) -> dict:
    """Recipient retrieval: only after the tier has released, only with the
    recipient code whose hash is configured on the worker. Downloads the
    ciphertext from Box and decrypts it on the worker."""
    # Authorization first: Box is not touched until release and code pass.
    # One recipient code per tier: only its SHA-256 hash is configured,
    # in STILL_VALID_RECIPIENT_SHA256_TIER<N>, with an optional expiry in
    # STILL_VALID_RECIPIENT_EXPIRES_TIER<N> (epoch seconds, UTC). The
    # legacy single hash, if present, applies to tier 0 only, so a code
    # for one tier can never open another.
    expected = os.environ.get(f"STILL_VALID_RECIPIENT_SHA256_TIER{tier_index}") or ""
    if not expected and tier_index == 0:
        expected = os.environ.get("STILL_VALID_RECIPIENT_SHA256") or ""
    if not expected:
        return {"ok": False, "error": "recipient code is not configured for this tier"}
    if not SV.tier_released(tier_index):
        # Refused before any Box call; the audit event says so, and the
        # evidence surface publishes these refusals.
        SV.record_event("retrieval_refused_unreleased",
                        {"tier_index": tier_index, "box_touched": False})
        return {"ok": False, "error": "tier has not released; packet stays sealed"}
    expires_raw = os.environ.get(f"STILL_VALID_RECIPIENT_EXPIRES_TIER{tier_index}") or ""
    try:
        expires_at = float(expires_raw) if expires_raw else None
    except ValueError:
        expires_at = None
    gate = SV.verify_recipient_code(tier_index, recipient_code, expected,
                                    expires_at=expires_at)
    if not gate["ok"]:
        return gate
    got = _box()
    if isinstance(got, dict):
        return got
    box, packets, inbox, still, disc = got
    key = _packet_key()
    if key is None:
        return {"ok": False, "error": "packet key is not configured on the private worker"}
    entries = box.list_folder(packets["id"]).get("entries", [])
    prefix = f"sealed-packet-tier{tier_index}-"
    candidates = [e for e in entries if e.get("name", "").startswith(prefix)]
    if not candidates:
        return {"ok": False, "error": "sealed packet not found in Box"}
    entry = sorted(candidates, key=lambda e: (e.get("modified_at") or e.get("created_at") or "", e["name"]))[-1]
    raw = box.download(entry["id"])
    envelope = json.loads(raw)
    blob = envelope["packet"]
    # Instance-bound AAD: the envelope names the instance the
    # ciphertext was sealed for. A swapped ciphertext or a relabeled
    # instance fails authentication. Envelopes sealed before instance
    # binding carry no id and open with the tier-only legacy AAD.
    instance_id = envelope.get("packet_instance_id")
    try:
        opened = json.loads(decrypt_packet(
            key, blob, packet_aad(tier_index, instance_id)))
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    SV.record_event("packet_retrieved",
                    {"tier_index": tier_index, "box_touched": True,
                     "box_file_id": entry["id"],
                     "file_sha256": hashlib.sha256(raw).hexdigest()})
    return {"ok": True, "tier_index": tier_index, "file_name": entry["name"],
            "file_id": entry["id"], "packet_instance_id": instance_id,
            "packet": opened,
            "file_sha256": hashlib.sha256(raw).hexdigest(),
            "item_hashes": [sha256_hex(canonical(
                {"tier": tier_index, "title": item["title"],
                 "body": item["body"]}))
                for item in opened["items"]],
            "manifest_root": SV.manifest()["root_hash"],
            "retrieved_from": "Box ciphertext, decrypted on the private worker"}


def _evidence():
    """(summary, files) from the Box objects, or an error dict."""
    got = _box()
    if isinstance(got, dict):
        return got, {}
    box, packets, inbox, still, disc = got
    from evidence import collect_evidence
    entries = box.list_folder(packets["id"]).get("entries", [])
    anchor = None
    anchor_path = Path(__file__).parent / "docs" / "evidence" / "ANCHOR.json"
    if anchor_path.exists():
        anchor = json.loads(anchor_path.read_text())
    return collect_evidence(entries, box.download, SV.verify_manifest,
                            SV.tier_released, iso_utc(time.time()),
                            audit_entries=SV.audit_log(),
                            audit_valid=SV.verify_audit(), anchor=anchor)


def box_evidence() -> dict:
    """Public proof summary: manifest chain, Box ciphertext objects,
    hashes, release status. No plaintext, no key, no code."""
    summary, _files = _evidence()
    return summary


def box_evidence_file(kind: str):
    """Raw Box file bytes for independent hashing: "manifest" or
    "tier<N>". Returns (file_name, bytes) or an error dict."""
    summary, files = _evidence()
    if not summary.get("ok"):
        return summary
    if kind not in files:
        return {"ok": False, "error": "evidence file not found"}
    return files[kind]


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
                    st["checkpoint"] = SV.checkpoint()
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
                    days = tuple(body.get("days") or [1, 3, 7, 30])
                    checkins = tuple(body.get("checkin_days") or [])
                    cache_key = (json.dumps(SV.policy, sort_keys=True),
                                 days, checkins)
                    if cache_key not in _SIM_CACHE:
                        _SIM_CACHE[cache_key] = simulate(
                            SV.policy, days, checkins)
                    return self._json(200, _SIM_CACHE[cache_key])
                if path == "/api/policy":
                    if MODE != "demo":
                        return self._json(403, {"ok": False, "error":
                            "policy editing is disabled on the worker in this build"})
                    manifest = SV.update_policy(body["policy"])
                    return self._json(200, {"ok": True,
                                            "root_hash": manifest["root_hash"]})
                if path == "/api/rehearse-retrieve":
                    # Public demo only: the recipient door, rehearsed on a
                    # synthetic packet and clock. This Sprite has no Box
                    # access and this endpoint never claims otherwise.
                    if MODE != "demo":
                        return self._json(403, {"ok": False, "error":
                            "retrieval rehearsal runs on the public demo; "
                            "real retrieval is the private worker"})
                    res = rehearsal_retrieve(
                        SV.policy, int(body.get("tier_index", -1)),
                        body.get("recipient_code", ""),
                        float(body.get("day", 0)))
                    return self._json(200 if res.get("ok") else 403, res)
                if path == "/api/box/seal":
                    res = box_seal()
                    return self._json(200 if res.get("ok") else 502, res)
                if path == "/api/box/retrieve":
                    res = box_retrieve(int(body.get("tier_index", -1)),
                                       body.get("recipient_code", ""))
                    return self._json(200 if res.get("ok") else 403, res)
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

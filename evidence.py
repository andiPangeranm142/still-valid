"""Public proof surface for the Box custody claim.

The private worker reads the sealed manifest and the packet ciphertext
objects back out of Box and publishes only what an outside checker needs
to verify them independently: object names, sizes, SHA-256 hashes, the
manifest hash chain and root, tier release status, and the raw Box
files themselves (ciphertext JSON and manifest JSON) so the checker can
hash the exact bytes and compare. No plaintext, no packet key, no
recipient code, and no Box credential ever appear here. In this build
every person and packet is synthetic and labeled.
"""
from __future__ import annotations

import base64
import hashlib
import json


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _latest(entries, prefix):
    cands = [e for e in entries if e.get("name", "").startswith(prefix)]
    if not cands:
        return None
    return sorted(cands, key=lambda e: (
        e.get("modified_at") or e.get("created_at") or "", e["name"]))[-1]


def collect_evidence(entries, download, verify_manifest, tier_released,
                     generated_at_iso):
    """Build the evidence summary plus the raw Box files behind it.

    entries: Box folder listing of the sealed-packets folder.
    download(file_id) -> bytes, straight from Box.
    Returns (summary_dict, files) where files maps "manifest" and
    "tier<N>" to (file_name, raw_bytes) exactly as stored in Box.
    """
    manifest_entry = _latest(entries, "sealed-manifest-")
    if not manifest_entry:
        return {"ok": False, "error": "sealed manifest not found in Box"}, {}
    manifest_raw = download(manifest_entry["id"])
    manifest_doc = json.loads(manifest_raw)
    manifest = manifest_doc.get("manifest") or {}
    packet_files = {p["tier_index"]: p
                    for p in manifest_doc.get("packet_files", [])}
    files = {"manifest": (manifest_entry["name"], manifest_raw)}

    tiers = []
    for mt in manifest.get("tiers", []):
        i = mt["tier_index"]
        declared = packet_files.get(i) or {}
        entry = next((e for e in entries
                      if e.get("id") == declared.get("file_id")), None)
        if entry is None:
            entry = _latest(entries, f"sealed-packet-tier{i}-")
        packet = None
        if entry is not None:
            raw = download(entry["id"])
            files[f"tier{i}"] = (entry["name"], raw)
            blob = (json.loads(raw).get("packet") or {})
            ciphertext = blob.get("ciphertext") or ""
            try:
                ciphertext_bytes = len(base64.b64decode(ciphertext))
            except Exception:
                ciphertext_bytes = None
            packet = {
                "file_name": entry["name"],
                "file_id": entry["id"],
                "size_bytes": len(raw),
                "sha256": _sha256(raw),
                "sha256_declared_in_manifest": declared.get("sha256"),
                "sha256_matches_manifest":
                    _sha256(raw) == declared.get("sha256"),
                "encryption": blob.get("alg"),
                "blob_version": blob.get("v"),
                "nonce": blob.get("nonce"),
                "ciphertext_bytes": ciphertext_bytes,
                "ciphertext_preview": ciphertext[:96] + "..."
                if len(ciphertext) > 96 else ciphertext,
                "download_path": f"/api/evidence/packet/{i}",
            }
        tiers.append({
            "tier_index": i,
            "name": mt.get("name"),
            "recipient": mt.get("recipient"),
            "silence_hours": mt.get("silence_hours"),
            "cooling_off_hours": mt.get("cooling_off_hours"),
            "released": bool(tier_released(i)),
            "items": [{"title": it.get("title"),
                       "item_hash": it.get("item_hash"),
                       "chain_hash": it.get("chain_hash")}
                      for it in mt.get("items", [])],
            "packet_file": packet,
        })

    objects = [{"name": e["name"], "id": e["id"],
                "size_bytes": e.get("size")}
               for e in entries
               if e.get("name", "").startswith("sealed-")]
    summary = {
        "ok": True,
        "synthetic": True,
        "generated_at_iso": generated_at_iso,
        "timezone": "UTC",
        "source": "Box objects read back by the private worker; "
                  "this gateway has no Box access and no packet key",
        "manifest": {
            "file_name": manifest_entry["name"],
            "file_id": manifest_entry["id"],
            "size_bytes": len(manifest_raw),
            "sha256": _sha256(manifest_raw),
            "root_hash": manifest.get("root_hash"),
            "sealed_at_iso": manifest.get("sealed_at_iso"),
            "hash_chain_valid": bool(verify_manifest(manifest)),
            "checkpoint": manifest_doc.get("checkpoint"),
            "audit_valid_at_seal": manifest_doc.get("audit_valid"),
            "download_path": "/api/evidence/manifest",
        },
        "tiers": tiers,
        "box_objects": sorted(objects, key=lambda o: o["name"]),
        "verify_yourself": [
            "Download the manifest file and each packet file below; "
            "they are the exact bytes stored in Box.",
            "SHA-256 the manifest file and compare with manifest.sha256. "
            "SHA-256 each packet file and compare with its "
            "sha256_declared_in_manifest and with the hash in its "
            "file name.",
            "Open a packet file: it holds ciphertext only, no readable "
            "packet body. The manifest holds titles and hashes, "
            "never bodies.",
            "Retrieve a released tier with its recipient code on the "
            "recipient page. The response carries item hashes; compare "
            "them with the manifest items for that tier here.",
            "A tier that has not released, and a wrong code, are "
            "refused before Box is touched.",
        ],
    }
    return summary, files

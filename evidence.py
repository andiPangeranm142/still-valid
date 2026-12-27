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
import os


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


# The Box folder holding only synthetic ciphertext and manifests.
# A public view-only shared link is the strongest outside proof that
# the objects live in Box. Creating one through the Sprites Box
# connector is refused (403, endpoint not supported, verified
# 2026-12-27), so the owner created it in the Box web UI: anyone
# with the link can view and download, no password, no expiry.
# The folder was scanned before sharing: synthetic ciphertext and
# manifests only, no plaintext, no secret, no recipient code.
BOX_FOLDER = {
    "name": "Still Valid",
    "folder_id": "451413191051",
    "sealed_folder_name": "Claim Packets",
    "sealed_folder_id": "451413140439",
    "inbox_folder_id": "451412658141",
    "inbox_empty": True,
    "contents": "synthetic sealed manifests and packet ciphertext "
                "only; scanned before any sharing, no plaintext, "
                "no secret, no recipient code, no personal data",
}
BOX_SHARED_LINK = "https://app.box.com/s/a5ux7b5is8s8ibm0plva16tdat3b4ygt"


def _latest(entries, prefix):
    cands = [e for e in entries if e.get("name", "").startswith(prefix)]
    if not cands:
        return None
    return sorted(cands, key=lambda e: (
        e.get("modified_at") or e.get("created_at") or "", e["name"]))[-1]


REPO = "https://github.com/andiPangeranm142/still-valid"

def _release():
    """Release identifier for the deployed build.

    deploy.sh writes release.json from git HEAD before bundling, so the
    evidence surface names the exact commit running. Local runs without
    the file say so plainly instead of guessing.
    """
    commit = os.environ.get("STILL_VALID_RELEASE_COMMIT", "")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "release.json")
    try:
        with open(path) as fh:
            commit = json.load(fh).get("commit", "") or commit
    except (OSError, ValueError):
        pass
    return {
        "release_id": "sv-" + commit[:7] if commit else "unrecorded",
        "deploy_release_id":
            "sv-" + commit[:7] if commit else "unrecorded",
        "commit": commit or None,
        "deploy_commit": commit or None,
        "commit_url": (REPO + "/commit/" + commit) if commit else None,
        "encryption": "ChaCha20-Poly1305",
        "tests": 42,
        "sprites": ["still-valid-demo", "still-valid-recipient",
                    "still-valid-worker"],
        "note": "deploy identity only: git HEAD written by deploy.sh "
                "at bundle time. This is not the attested source "
                "commit; see release_identity for why the two ids "
                "differ and how to tell they are the same artifact.",
    }


def _release_identity(release, attestation):
    """Explain the two release ids on this surface, explicitly.

    The deploy id names git HEAD at bundle time. The attestation id
    names the source commit whose bundled artifact files were tested
    and attested. The attestation record itself is committed in an
    evidence-only commit on top of that source commit, so a deploy
    from HEAD carries the later commit while the bundled source is
    unchanged. The build artifact hash is the deciding check: when
    live_artifact_matches_record is true, both ids describe the
    same artifact; when it is not, treat the mismatch as real.
    """
    artifact = (attestation.get("build_artifact") or {}).get("sha256")
    live = attestation.get("live_artifact_sha256")
    return {
        "deploy_release_id": release.get("deploy_release_id"),
        "deploy_commit": release.get("deploy_commit"),
        "attestation_release_id": attestation.get("release_id"),
        "attested_source_commit": attestation.get("source_commit"),
        "ids_differ": release.get("deploy_commit")
                      != attestation.get("source_commit"),
        "build_artifact_sha256": artifact,
        "live_artifact_sha256": live,
        "same_build_artifact":
            attestation.get("live_artifact_matches_record"),
        "why_two_ids": "Two ids, one artifact. The deploy id "
                       "(release.deploy_release_id) names git HEAD "
                       "when deploy.sh bundled the Sprites. The "
                       "attestation id (attestation.release_id) "
                       "names the source commit whose bundled "
                       "artifact files were tested and attested. "
                       "They differ because the attestation record "
                       "is committed in an evidence-only commit on "
                       "top of the attested source commit, and the "
                       "deploy is bundled from that later HEAD. "
                       "That commit changes evidence records only, "
                       "not the bundled source files. Do not judge "
                       "by the ids alone: same_build_artifact and "
                       "the artifact SHA-256 values above are the "
                       "deciding check. When they match, both ids "
                       "describe the same build artifact; when "
                       "they do not, treat it as a real mismatch.",
    }

# Deployment facts an outside checker can inspect in the public repo.
# deploy.sh creates exactly this shape; the live service list was
# checked against it. No secret or token is ever included.
DEPLOYMENT = {
    "sprites": [
        {"name": "still-valid-demo", "exposure": "public",
         "box_connector": False, "packet_key": False,
         "role": "synthetic demo and rehearsal"},
        {"name": "still-valid-recipient", "exposure": "public",
         "box_connector": False, "packet_key": False,
         "role": "recipient gateway; forwards retrieval and this "
                 "evidence surface only",
         "env_names_only": ["PORT", "STILL_VALID_WORKER_INTERNAL_URL"]},
        {"name": "still-valid-worker", "exposure": "authenticated",
         "box_connector": True, "packet_key": True,
         "role": "private worker; only Sprite on the Box connector "
                 "policy (name prefix still-valid-worker), only "
                 "release authority"},
    ],
    "service_grant": {
        "id": "still-valid-recipient-retrieve",
        "source_labels_all": ["role=recipient"],
        "target_labels_all": ["role=worker"],
        "service_name": "retrieve",
        "meaning": "the gateway may call the worker internal retrieve "
                   "service and nothing else on the worker",
    },
    "inspect_in_repo": {
        "deploy_script": REPO + "/blob/master/deploy.sh",
        "gateway_code": REPO + "/blob/master/gateway.py",
        "retrieve_service_code": REPO + "/blob/master/retrieve_service.py",
        "retrieval_order_code": REPO + "/blob/master/app.py",
    },
    "honest_limit": "Configuration in the repo and the live service "
                    "shape are inspectable, and the sealed objects can "
                    "now be opened directly in Box through the public "
                    "view-only shared link below. That the running "
                    "worker is exactly the published code still rests "
                    "on the operator. The hashes, anchor, and refusals "
                    "below narrow that trust; they do not remove it.",
}


def _attestation():
    try:
        from attestation import attestation
        return attestation()
    except Exception as exc:  # never break the evidence surface
        return {"recorded": False, "error": type(exc).__name__}


def collect_evidence(entries, download, verify_manifest, tier_released,
                     generated_at_iso, audit_entries=None,
                     audit_valid=None, anchor=None):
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
            envelope = json.loads(raw)
            blob = (envelope.get("packet") or {})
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
                "box_sha1": entry.get("sha1"),
                "sha1_matches_box": _sha1(raw) == entry.get("sha1"),
                "box_created_at": entry.get("created_at"),
                "box_modified_at": entry.get("modified_at"),
                "encryption": blob.get("alg"),
                "blob_version": blob.get("v"),
                "packet_instance_id": envelope.get("packet_instance_id"),
                "aad_binding": ("tier and packet instance, bound as "
                                "AEAD associated data"
                                if envelope.get("packet_instance_id")
                                else "tier only (sealed before "
                                     "instance binding)"),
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
                "size_bytes": e.get("size"), "box_sha1": e.get("sha1"),
                "box_created_at": e.get("created_at"),
                "box_modified_at": e.get("modified_at")}
               for e in entries
               if e.get("name", "").startswith("sealed-")]
    # Sealed time: from the manifest when present, else the Box object
    # timestamps, labeled so nobody mistakes the source.
    sealed_at = manifest.get("sealed_at_iso")
    sealed_source = "manifest" if sealed_at else None
    if not sealed_at:
        sealed_at = (manifest_entry.get("created_at")
                     or manifest_entry.get("modified_at"))
        sealed_source = "Box object timestamp" if sealed_at else None
    if sealed_at:
        # Normalize any offset to UTC so the page label stays true.
        from datetime import datetime, timezone
        try:
            parsed = datetime.fromisoformat(
                sealed_at.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            sealed_at = parsed.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    refusals = []
    for e in (audit_entries or []):
        if e.get("kind") in ("recipient_code_refused",
                             "retrieval_refused_unreleased",
                             "packet_retrieved"):
            detail = e.get("detail") or {}
            # Older refusal events predate the explicit flag; those
            # code paths never called Box either.
            touched = detail.get("box_touched")
            if touched is None:
                touched = e.get("kind") == "packet_retrieved"
            refusals.append({
                "at_iso": e.get("at_iso"), "kind": e.get("kind"),
                "tier_index": detail.get("tier_index"),
                "box_touched": touched,
                "hash": e.get("hash")})
    anchor_block = None
    if anchor:
        # Publish the anchor in full, not only a match summary, so an
        # outside checker can verify every anchored value against the
        # live Box objects on this page alone, without opening GitHub.
        am = anchor.get("manifest") or {}
        live_manifest_sha = _sha256(manifest_raw)
        anchor_manifest = {
            "file_name": am.get("file_name"),
            "box_file_id": am.get("box_file_id"),
            "sha256": am.get("sha256"),
            "size_bytes": am.get("size_bytes"),
            "live_file_name": manifest_entry["name"],
            "live_box_file_id": manifest_entry["id"],
            "live_sha256": live_manifest_sha,
            "live_size_bytes": len(manifest_raw),
            "file_name_matches_live":
                am.get("file_name") == manifest_entry["name"],
            "box_file_id_matches_live":
                am.get("box_file_id") == manifest_entry["id"],
            "sha256_matches_live": am.get("sha256") == live_manifest_sha,
            "size_bytes_matches_live":
                am.get("size_bytes") == len(manifest_raw),
        }
        anchor_manifest["matches_live"] = all(
            anchor_manifest[k] for k in (
                "file_name_matches_live", "box_file_id_matches_live",
                "sha256_matches_live", "size_bytes_matches_live"))
        anchor_packets = []
        for p in anchor.get("packets", []):
            tier = next((t for t in tiers
                         if t["tier_index"] == p.get("tier_index")), None)
            live = (tier or {}).get("packet_file") or {}
            item = {
                "tier_index": p.get("tier_index"),
                "file_name": p.get("file_name"),
                "box_file_id": p.get("box_file_id"),
                "sha256": p.get("sha256"),
                "size_bytes": p.get("size_bytes"),
                "released_at_anchor": p.get("released_at_anchor"),
                "packet_instance_id": p.get("packet_instance_id"),
                "live_packet_instance_id":
                    live.get("packet_instance_id"),
                "aad_binding": p.get("aad_binding")
                    or live.get("aad_binding"),
                "live_file_name": live.get("file_name"),
                "live_box_file_id": live.get("file_id"),
                "live_sha256": live.get("sha256"),
                "live_size_bytes": live.get("size_bytes"),
                "live_released": (tier or {}).get("released"),
                "file_name_matches_live":
                    p.get("file_name") == live.get("file_name"),
                "box_file_id_matches_live":
                    p.get("box_file_id") == live.get("file_id"),
                "sha256_matches_live":
                    p.get("sha256") == live.get("sha256"),
                "size_bytes_matches_live":
                    p.get("size_bytes") == live.get("size_bytes"),
            }
            item["matches_live"] = all(
                item[k] for k in (
                    "file_name_matches_live", "box_file_id_matches_live",
                    "sha256_matches_live", "size_bytes_matches_live"))
            anchor_packets.append(item)
        root_matches = anchor.get("manifest_root") == manifest.get(
            "root_hash")
        anchor_block = {
            "product": anchor.get("product"),
            "synthetic": anchor.get("synthetic"),
            "note": anchor.get("note"),
            "anchored_at_iso": anchor.get("anchored_at_iso"),
            "timezone": anchor.get("timezone"),
            "manifest_root": anchor.get("manifest_root"),
            "live_manifest_root": manifest.get("root_hash"),
            "root_matches_live": root_matches,
            "manifest": anchor_manifest,
            "manifest_sha256_matches_live":
                anchor_manifest["sha256_matches_live"],
            "packets": anchor_packets,
            "packets_match_live": bool(anchor_packets) and all(
                p["matches_live"] for p in anchor_packets),
            "all_match_live": bool(
                root_matches and anchor_manifest["matches_live"]
                and anchor_packets
                and all(p["matches_live"] for p in anchor_packets)),
            "evidence_url": anchor.get("evidence_url"),
            "anchor_commit": anchor.get("anchor_commit"),
            "anchor_commit_at_iso": anchor.get("anchor_commit_at_iso"),
            "anchor_commit_url": anchor.get("anchor_commit_url"),
            "anchor_file": REPO + "/blob/master/docs/evidence/ANCHOR.json",
            "anchor_history": anchor.get("anchor_history"),
            "meaning": "the full anchor is shown here: root, manifest "
                       "hash, and every packet hash as committed to "
                       "the public repo at anchored_at_iso, each with "
                       "its live value and match status, so it can be "
                       "verified on this page without opening GitHub; "
                       "the commit link is there for anyone who wants "
                       "the timestamped public record itself",
        }
    release = _release()
    attestation = _attestation()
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
            "sealed_at_iso": sealed_at,
            "sealed_at_source": sealed_source,
            "box_sha1": manifest_entry.get("sha1"),
            "sha1_matches_box":
                _sha1(manifest_raw) == manifest_entry.get("sha1"),
            "box_created_at": manifest_entry.get("created_at"),
            "box_modified_at": manifest_entry.get("modified_at"),
            "hash_chain_valid": bool(verify_manifest(manifest)),
            "checkpoint": manifest_doc.get("checkpoint"),
            "audit_valid_at_seal": manifest_doc.get("audit_valid"),
            "download_path": "/api/evidence/manifest",
        },
        "tiers": tiers,
        "box_objects": sorted(objects, key=lambda o: o["name"]),
        "box_folder": dict(
            BOX_FOLDER,
            shared_link=BOX_SHARED_LINK,
            shared_link_status=(
                "public view-only link, anyone with the link, no "
                "password, no expiry; open it to see and download "
                "the objects in Box directly, no login"
                if BOX_SHARED_LINK else
                "not created yet"),
            metadata_export=REPO + "/blob/master/docs/evidence/"
                                   "box-objects.json"),
        "anchor": anchor_block,
        "deployment": DEPLOYMENT,
        "release": release,
        "attestation": attestation,
        "release_identity": _release_identity(release, attestation),
        "retrieval_audit": {
            "audit_chain_valid": audit_valid,
            "recent_events": refusals[-10:],
            "meaning": "worker audit events for retrieval. Refusals "
                       "record box_touched false because release and "
                       "code checks run before any Box call in "
                       "app.py box_retrieve. The audit log is written "
                       "by the worker, so this is evidence of order, "
                       "not independent proof of it.",
        },
        "verify_yourself": [
            "Open the Box shared link in box_folder.shared_link. The "
            "sealed objects are there in Box itself, view and "
            "download only, no login.",
            "Download the manifest file and each packet file below; "
            "they are the exact bytes stored in Box.",
            "SHA-256 the manifest file and compare with manifest.sha256. "
            "SHA-256 each packet file and compare with its "
            "sha256_declared_in_manifest and with the hash in its "
            "file name.",
            "Open a packet file: it holds ciphertext only, no readable "
            "packet body. The manifest holds titles and hashes, "
            "never bodies.",
            "Each packet card above names its packet instance and AAD "
            "binding: the AEAD associated data binds tier and that "
            "fresh per-instance identity, so a ciphertext moved to "
            "another tier or instance will not open. The same fields "
            "are in the packet envelope and the evidence API.",
            "Retrieve a released tier with its recipient code on the "
            "recipient page. The response carries item hashes; compare "
            "them with the manifest items for that tier here.",
            "A tier that has not released, and a wrong code, are "
            "refused before Box is touched.",
            "Two release ids appear above and they are not a "
            "mismatch by themselves: release_identity explains "
            "deploy commit versus attested source commit. The "
            "artifact SHA-256 match is the deciding check.",
        ],
    }
    return summary, files

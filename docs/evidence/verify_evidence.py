#!/usr/bin/env python3
"""Judge-runnable verification for Still Valid. No network needed.

Run from a public clone, staying on master (the attestation
record is committed after the source commit it attests, so do
not check out source_commit to verify the current record):
    git clone https://github.com/andiPangeranm142/still-valid
    cd still-valid
    pip install -r requirements.lock
    python3 docs/evidence/verify_evidence.py

Checks, each printed PASS or FAIL:
1. Evidence bundle hashes match the committed anchor.
2. Release attestation artifact and lockfile hashes recompute
   from this clone's source.
3. New seals are always v2 ChaCha20-Poly1305, and relabeling a
   blob to another version is refused (no downgrade).
4. Test result record is bound to a full source commit.
Optional: --live also fetches the evidence API and compares its
attestation and manifest root with this clone.
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                    "..", ".."))
sys.path.insert(0, ROOT)

FAILURES = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name +
          (f"  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def load(rel: str) -> dict:
    with open(os.path.join(ROOT, rel)) as fh:
        return json.load(fh)


def main() -> int:
    # Packaging guard: this script verifies a public clone, not a
    # lone downloaded copy. Say so plainly instead of crashing.
    for rel in ("core.py", "attestation.py", "requirements.lock",
                "docs/evidence/ANCHOR.json",
                "docs/evidence/EVIDENCE_BUNDLE.json",
                "docs/evidence/RELEASE_ATTESTATION.json"):
        if not os.path.exists(os.path.join(ROOT, rel)):
            print("FAIL packaging: " + rel + " not found. Run from "
                  "a public clone: git clone "
                  "https://github.com/andiPangeranm142/still-valid "
                  "then python3 docs/evidence/verify_evidence.py")
            return 1
    anchor = load("docs/evidence/ANCHOR.json")
    bundle = load("docs/evidence/EVIDENCE_BUNDLE.json")
    check("bundle manifest root matches anchor",
          bundle["manifest"]["root"] == anchor["manifest_root"])
    check("bundle manifest hash matches anchor",
          bundle["manifest"]["sha256"] == anchor["manifest"]["sha256"])
    check("bundle ciphertext hashes match anchor",
          [p["sha256"] for p in bundle["ciphertext_objects"]] ==
          [p["sha256"] for p in anchor["packets"]])
    check("bundle Box object ids match anchor",
          [p["box_file_id"] for p in bundle["ciphertext_objects"]] ==
          [p["box_file_id"] for p in anchor["packets"]])
    check("five outside authorization cases recorded",
          len(bundle["outside_authorization_cases"]) == 5)

    import attestation
    rec = load("docs/evidence/RELEASE_ATTESTATION.json")
    check("attestation artifact hash recomputes from clone",
          rec["build_artifact"]["sha256"] ==
          attestation.artifact_sha256(ROOT),
          rec["build_artifact"]["sha256"][:16])
    check("attestation lockfile hash recomputes from clone",
          rec["dependency_lockfile_sha256"] ==
          attestation.lockfile_sha256(ROOT))
    check("attestation names three deployments",
          len(rec["deployments"]) == 3)
    tests = rec.get("tests") or {}
    check("test result bound to full commit",
          len(tests.get("source_commit") or "") == 40 and
          tests.get("result") == "OK",
          f"{tests.get('tests_run')} tests")

    import core
    key = bytes(range(32))
    instance = core.new_packet_instance_id()
    aad = core.packet_aad(0, instance)
    blob = core.encrypt_packet(key, b"verify me", aad)
    check("new seal is v2 ChaCha20-Poly1305",
          blob["v"] == 2 and blob["alg"] == "ChaCha20-Poly1305")
    cross_instance_refused = False
    try:
        core.decrypt_packet(
            key, blob,
            core.packet_aad(0, core.new_packet_instance_id()))
    except ValueError:
        cross_instance_refused = True
    check("v2 packet opens only for its tier and instance",
          core.decrypt_packet(key, blob, aad) == b"verify me"
          and cross_instance_refused)
    for label, bad in [("v2 relabeled v1", dict(blob, v=1)),
                       ("unknown version", dict(blob, v=3))]:
        try:
            core.decrypt_packet(key, bad, aad)
            check(label + " refused", False)
        except ValueError:
            check(label + " refused", True)

    if "--live" in sys.argv:
        import urllib.request
        url = ("https://still-valid-recipient-camjo.sprites.app"
               "/api/evidence")
        live = None
        for _ in range(3):
            try:
                req = urllib.request.Request(url, headers={
                    "Accept-Encoding": "identity",
                    "User-Agent": "still-valid-verify/1"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    try:
                        body = resp.read()
                    except Exception as exc:  # IncompleteRead: use partial
                        body = getattr(exc, "partial", b"")
                    live = json.loads(body)
                break
            except Exception:
                continue
        if live is None:
            check("live evidence API reachable", False)
            print("RESULT: FAILURES")
            return 1
        check("live manifest root matches anchor",
              live["manifest"]["root_hash"] == anchor["manifest_root"])
        live_att = live.get("attestation") or {}
        check("live artifact hash matches attestation record",
              (live_att.get("build_artifact") or {}).get("sha256") ==
              rec["build_artifact"]["sha256"])
        check("live source commit matches attestation record",
              live_att.get("source_commit") == rec["source_commit"])

    print("RESULT:", "ALL PASS" if not FAILURES
          else f"{len(FAILURES)} FAILURES")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())

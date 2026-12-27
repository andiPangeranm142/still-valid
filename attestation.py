"""Reproducible release attestation for Still Valid.

One record binds the deployed system to its source: full commit,
dependency lockfile hash, build artifact hash over the exact source
files deploy.sh bundles, the three Sprite deployment identifiers,
the release id, and the test result recorded for that commit.
Anyone can recompute every hash from a public clone with
docs/evidence/verify_evidence.py. No secret is included.
"""
from __future__ import annotations

import hashlib
import json
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = "https://github.com/andiPangeranm142/still-valid"

# The exact source set deploy.sh bundles into the Sprites.
ARTIFACT_FILES = [
    "app.py", "core.py", "box_client.py", "evidence.py",
    "attestation.py", "tick.py", "gateway.py", "retrieve_service.py",
    "requirements.txt", "requirements.lock",
    "static/index.html", "static/app.js", "static/style.css",
]

DEPLOYMENTS = [
    {"sprite": "still-valid-demo", "role": "demo",
     "url": "https://still-valid-demo-camjo.sprites.app",
     "exposure": "public", "box_connector": False},
    {"sprite": "still-valid-recipient", "role": "recipient gateway",
     "url": "https://still-valid-recipient-camjo.sprites.app",
     "exposure": "public", "box_connector": False},
    {"sprite": "still-valid-worker", "role": "private worker",
     "url": "https://still-valid-worker-camjo.sprites.app",
     "exposure": "authenticated", "box_connector": True},
]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifact_sha256(root: str = ROOT) -> str:
    """Hash over sorted 'path\\0sha256(file)\\n' lines. Deterministic
    for identical source, independent of timestamps or tar format."""
    lines = []
    for rel in sorted(ARTIFACT_FILES):
        with open(os.path.join(root, rel), "rb") as fh:
            lines.append(f"{rel}\0{_sha256(fh.read())}\n")
    return _sha256("".join(lines).encode())


def lockfile_sha256(root: str = ROOT) -> str:
    with open(os.path.join(root, "requirements.lock"), "rb") as fh:
        return _sha256(fh.read())


def _commit(root: str = ROOT) -> str:
    commit = os.environ.get("STILL_VALID_RELEASE_COMMIT", "")
    try:
        with open(os.path.join(root, "release.json")) as fh:
            commit = json.load(fh).get("commit", "") or commit
    except (OSError, ValueError):
        pass
    return commit


def _test_result(root: str = ROOT) -> dict:
    path = os.path.join(root, "docs", "evidence", "test-results.json")
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"recorded": False}


def attestation(root: str = ROOT) -> dict:
    # Prefer the committed record when the deployed artifact hash
    # still matches it: the record commit and the deploy commit
    # differ by the evidence-only commit, the source does not.
    record_path = os.path.join(root, "docs", "evidence",
                               "RELEASE_ATTESTATION.json")
    try:
        with open(record_path) as fh:
            record = json.load(fh)
        live_hash = artifact_sha256(root)
        if (record.get("build_artifact") or {}).get("sha256") == live_hash:
            record["live_artifact_sha256"] = live_hash
            record["live_artifact_matches_record"] = True
            record["deployed_commit"] = _commit(root) or None
            return record
    except (OSError, ValueError, KeyError):
        pass
    commit = _commit(root)
    return {
        "product": "Still Valid",
        "synthetic_proof_instance": True,
        "release_id": "sv-" + commit[:7] if commit else "unrecorded",
        "source_commit": commit or None,
        "source_commit_url": (REPO + "/commit/" + commit) if commit else None,
        "repository": REPO,
        "dependency_lockfile": "requirements.lock",
        "dependency_lockfile_sha256": lockfile_sha256(root),
        "build_artifact": {
            "definition": "SHA-256 over sorted path and per-file "
                          "SHA-256 lines for the exact source set "
                          "deploy.sh bundles; see attestation.py "
                          "ARTIFACT_FILES",
            "files": sorted(ARTIFACT_FILES),
            "sha256": artifact_sha256(root),
        },
        "deployments": DEPLOYMENTS,
        "encryption": "ChaCha20-Poly1305 (seal format v2; v1 is "
                      "decrypt-only legacy, never produced)",
        "tests": _test_result(root),
        "verify": [
            "git clone " + REPO,
            "git checkout <source_commit>",
            "pip install -r requirements.lock",
            "python3 docs/evidence/verify_evidence.py",
            "python3 -m unittest discover -s tests",
            "Compare build_artifact.sha256 and "
            "dependency_lockfile_sha256 with the live record at "
            "https://still-valid-recipient-camjo.sprites.app"
            "/api/evidence (attestation block).",
        ],
        "honest_limit": "This record binds the published source, "
                        "lockfile, artifact hash, deployments, and "
                        "test result to one release. That the running "
                        "worker is exactly this code still rests on "
                        "the operator; the hashes make any drift "
                        "detectable against the public clone.",
    }

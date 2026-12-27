"""Still Valid core: a silence state machine with sealed, staged disclosure.

The owner proves presence with periodic check-ins. If silence passes the
thresholds the owner set, escalation tiers move through a cooling-off window
before anything is released. A check-in inside that window cancels the
pending release as a false alarm, with proof recorded in a hash-chained,
append-only audit log. Sealed packet contents are committed into a SHA-256
hash chain so tampering is detectable and no tier opens before its time.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field

GENESIS = "0" * 64
MAX_CLOCK_SKEW_S = 300


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iso_utc(ts):
    """Epoch seconds -> ISO 8601 with explicit UTC offset. None stays None."""
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")


def phrase_hash(phrase: str) -> str:
    return sha256_hex(phrase.strip().lower().encode())


# ---------- encrypted packet vault (Box custody) ----------
# Packet contents are encrypted before they leave the worker Sprite, so Box
# holds ciphertext, not plaintext. ChaCha20-Poly1305 AEAD from the
# maintained `cryptography` package, fresh 96-bit random nonce per packet,
# tier and packet identity as associated data. The packet key lives only
# in the worker environment, never in Box, the demo, or the gateway.
# Version 1 blobs (the old stdlib construction) still decrypt so packets
# sealed before the migration stay readable; new seals are always v2.

def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]


def encrypt_packet(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    if len(key) != 32:
        raise ValueError("packet key must be exactly 32 bytes")
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    nonce = secrets.token_bytes(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return {"v": 2, "alg": "ChaCha20-Poly1305",
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode()}


def decrypt_packet(key: bytes, blob: dict, aad: bytes) -> bytes:
    nonce = base64.b64decode(blob["nonce"])
    ciphertext = base64.b64decode(blob["ciphertext"])
    if blob.get("v") == 2:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        from cryptography.exceptions import InvalidTag
        try:
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise ValueError("packet authentication failed: tampered or wrong key")
    if blob.get("v") != 1:
        raise ValueError("unknown packet seal version; refused")
    candidates = [aad]
    if aad.startswith(b"still-valid:tier:"):
        candidates.append(b"tier:" + aad.split(b":")[2])
    for candidate in candidates:
        expected = hmac.new(key, b"still-valid-v1" + candidate + nonce + ciphertext,
                            hashlib.sha256).hexdigest()
        if secrets.compare_digest(expected, blob.get("mac", "")):
            break
    else:
        raise ValueError("packet authentication failed: tampered or wrong key")
    stream = _keystream(key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def new_packet_instance_id() -> str:
    """Unique identity for one sealed packet instance (128-bit).

    Generated fresh at every seal and stored in the public packet
    envelope in Box. It is not a secret: its job is to be bound into
    the AEAD associated data, so a ciphertext sealed for one instance
    cannot be presented as another instance of the same tier."""
    return "pkt-" + secrets.token_hex(16)


def packet_aad(tier_index: int, instance_id: str | None = None) -> bytes:
    """AEAD associated data binding tier and packet instance.

    New seals always pass a fresh instance_id, so the AAD is unique
    per packet instance, not only per tier: swapping a ciphertext
    into another instance's envelope, or relabeling its tier, fails
    authentication. The instance-free form exists only to open
    packets sealed before instance binding; nothing new is sealed
    with it."""
    if instance_id is None:
        return (f"still-valid:tier:{tier_index}"
                f":packet:sealed-packet-tier{tier_index}").encode()
    if not instance_id or any(c in instance_id for c in ": \t\r\n"):
        raise ValueError("packet instance id is malformed")
    return (f"still-valid:tier:{tier_index}"
            f":packet-instance:{instance_id}").encode()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Tier:
    name: str
    silence_hours: float          # silence needed before this tier arms
    cooling_off_hours: float      # cancellable window before release
    recipient: str                # trusted person label (synthetic in demo)
    contents: list = field(default_factory=list)  # list of {title, body}

    def to_dict(self):
        return {
            "name": self.name,
            "silence_hours": self.silence_hours,
            "cooling_off_hours": self.cooling_off_hours,
            "recipient": self.recipient,
            "contents": self.contents,
        }

    @staticmethod
    def from_dict(d):
        return Tier(d["name"], float(d["silence_hours"]), float(d["cooling_off_hours"]),
                    d["recipient"], list(d.get("contents", [])))


def default_policy() -> dict:
    return {
        "owner_label": "the owner",
        "checkin_interval_hours": 24,
        "tiers": [
            Tier("First call", 72, 24, "Trusted person A (synthetic)", [
                {"title": "Please check on me",
                 "body": "I have not checked in for three days. Please call, then visit if I do not answer."},
            ]).to_dict(),
            Tier("Sealed packet", 168, 48, "Trusted person A (synthetic)", [
                {"title": "Where things are",
                 "body": "Spare key, landlord contact, pet care notes, and the list of people to call first."},
                {"title": "Bills that cannot wait",
                 "body": "Rent, utilities, and subscriptions that keep running, with due dates."},
            ]).to_dict(),
            Tier("Full packet", 720, 72, "Trusted person B (synthetic)", [
                {"title": "Accounts inventory",
                 "body": "Every account that matters, where it lives, and how recovery is supposed to work."},
                {"title": "My wishes",
                 "body": "What I want done, in my own words, written while I could still answer."},
            ]).to_dict(),
        ],
    }


class StillValid:
    """Persistent silence machine. All times are epoch seconds (float)."""

    def __init__(self, db_path: str = ":memory:", policy: dict | None = None,
                 synthetic: bool = True, presence_phrase_hash: str | None = None):
        self.synthetic = synthetic
        # The real presence phrase never lives in code or on the public demo.
        # The private worker receives only its SHA-256 hash via environment.
        self.presence_phrase_hash = presence_phrase_hash
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._init_schema()
        if self._get("policy") is None:
            self._set("policy", json.dumps(policy or default_policy()))
            self._set("last_checkin_at", str(time.time()))
            self._set("checkin_seq", "0")
            self._set("last_seen_at", str(time.time()))
            self._audit(time.time(), "policy_created", {"synthetic": synthetic})
            self._reseal(time.time())

    # ---------- storage ----------
    def _init_schema(self):
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, used_at REAL);
            CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, issued_at REAL);
            CREATE TABLE IF NOT EXISTS audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                at REAL, kind TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
            CREATE TABLE IF NOT EXISTS tier_state (
                tier_index INTEGER PRIMARY KEY, status TEXT,
                armed_at REAL, release_at REAL, released_at REAL);
            CREATE TABLE IF NOT EXISTS recipient_attempts (
                tier_index INTEGER PRIMARY KEY, failures INTEGER,
                window_start REAL, locked_until REAL);
            """
        )
        self.db.commit()

    def _get(self, k):
        row = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return row["v"] if row else None

    def _set(self, k, v):
        self.db.execute("INSERT INTO kv(k,v) VALUES(?,?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        self.db.commit()

    @property
    def policy(self) -> dict:
        return json.loads(self._get("policy"))

    def tiers(self) -> list[Tier]:
        return [Tier.from_dict(t) for t in self.policy["tiers"]]

    def last_checkin_at(self) -> float:
        return float(self._get("last_checkin_at"))

    # ---------- monotonic clock guard ----------
    def _guarded_now(self, now: float) -> float:
        """Never let time run backwards: a rolled-back clock cannot un-arm
        or prematurely release a tier, and cannot erase silence."""
        last_seen = float(self._get("last_seen_at") or 0)
        effective = max(now, last_seen)
        if effective > last_seen:
            self._set("last_seen_at", str(effective))
        return effective

    # ---------- audit hash chain ----------
    def _audit(self, at: float, kind: str, detail: dict) -> str:
        row = self.db.execute(
            "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        payload = {"at": at, "kind": kind, "detail": detail, "prev": prev}
        h = sha256_hex(canonical(payload))
        self.db.execute(
            "INSERT INTO audit(at,kind,detail,prev_hash,hash) VALUES(?,?,?,?,?)",
            (at, kind, json.dumps(detail, sort_keys=True), prev, h))
        self.db.commit()
        return h

    def record_event(self, kind: str, detail: dict) -> str:
        """Append one hash-chained audit event at the current time."""
        return self._audit(time.time(), kind, detail)

    def audit_log(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        return [{"seq": r["seq"], "at": r["at"], "at_iso": iso_utc(r["at"]),
                 "timezone": "UTC", "kind": r["kind"],
                 "detail": json.loads(r["detail"]), "hash": r["hash"],
                 "prev_hash": r["prev_hash"]} for r in rows]

    def verify_audit(self) -> bool:
        prev = GENESIS
        for e in self.audit_log():
            if e["prev_hash"] != prev:
                return False
            payload = {"at": e["at"], "kind": e["kind"],
                       "detail": e["detail"], "prev": prev}
            if sha256_hex(canonical(payload)) != e["hash"]:
                return False
            prev = e["hash"]
        return True

    # ---------- sealed packet ----------
    def _reseal(self, at: float) -> dict:
        """Commit every tier's contents into one hash chain, in tier order.
        The manifest proves what was sealed and in what order, without
        revealing contents of tiers that have not opened."""
        chain = GENESIS
        manifest_tiers = []
        for i, tier in enumerate(self.tiers()):
            items = []
            for item in tier.contents:
                item_hash = sha256_hex(canonical(
                    {"tier": i, "title": item["title"], "body": item["body"]}))
                chain = sha256_hex(canonical(
                    {"prev": chain, "item": item_hash, "tier": i,
                     "release_after_silence_hours": tier.silence_hours}))
                items.append({"title": item["title"], "item_hash": item_hash,
                              "chain_hash": chain})
            manifest_tiers.append({
                "tier_index": i, "name": tier.name, "recipient": tier.recipient,
                "silence_hours": tier.silence_hours,
                "cooling_off_hours": tier.cooling_off_hours, "items": items})
        manifest = {"sealed_at": at, "sealed_at_iso": iso_utc(at),
                    "timezone": "UTC", "synthetic": self.synthetic,
                    "tiers": manifest_tiers, "root_hash": chain}
        self._set("manifest", json.dumps(manifest))
        return manifest

    def manifest(self) -> dict:
        return json.loads(self._get("manifest"))

    def verify_manifest(self, manifest: dict | None = None) -> bool:
        """Recompute the chain from current contents and compare. Any edit
        to a sealed item, tier order, or release condition breaks it."""
        manifest = manifest or self.manifest()
        chain = GENESIS
        tiers = self.tiers()
        if len(manifest.get("tiers", [])) != len(tiers):
            return False
        for i, tier in enumerate(tiers):
            mt = manifest["tiers"][i]
            if mt["silence_hours"] != tier.silence_hours or len(mt["items"]) != len(tier.contents):
                return False
            for j, item in enumerate(tier.contents):
                item_hash = sha256_hex(canonical(
                    {"tier": i, "title": item["title"], "body": item["body"]}))
                if mt["items"][j]["item_hash"] != item_hash:
                    return False
                chain = sha256_hex(canonical(
                    {"prev": chain, "item": item_hash, "tier": i,
                     "release_after_silence_hours": tier.silence_hours}))
                if mt["items"][j]["chain_hash"] != chain:
                    return False
        return manifest.get("root_hash") == chain

    # ---------- check-in with replay protection ----------
    def issue_challenge(self, now: float | None = None) -> str:
        now = self._guarded_now(now if now is not None else time.time())
        nonce = secrets.token_hex(16)
        self.db.execute("INSERT INTO challenges(nonce,issued_at) VALUES(?,?)",
                        (nonce, now))
        self.db.commit()
        return nonce

    def checkin(self, nonce: str, phrase: str, now: float | None = None,
                client_at: float | None = None) -> dict:
        now = self._guarded_now(now if now is not None else time.time())
        if client_at is not None and client_at - now > MAX_CLOCK_SKEW_S:
            return {"ok": False, "error": "client clock is ahead of the server; check-in refused"}
        if not self.synthetic:
            if not self.presence_phrase_hash:
                return {"ok": False, "error": "presence phrase is not configured on the private worker"}
            if not secrets.compare_digest(phrase_hash(phrase or ""), self.presence_phrase_hash):
                return {"ok": False, "error": "presence phrase does not match"}
        # Synthetic demo: no phrase is shown, sent, or required. The button
        # records labeled synthetic proof only; it proves nothing about a
        # real owner and cannot unlock the worker.
        row = self.db.execute("SELECT nonce FROM challenges WHERE nonce=?",
                              (nonce,)).fetchone()
        if row is None:
            return {"ok": False, "error": "unknown or already used challenge; replay refused"}
        self.db.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
        self.db.execute("INSERT INTO nonces(nonce,used_at) VALUES(?,?)", (nonce, now))
        self.db.commit()

        cancelled = []
        for ts in self._tier_states():
            if ts["status"] == "pending":
                self._set_tier(ts["tier_index"], "cancelled", ts["armed_at"],
                               ts["release_at"], None)
                cancelled.append(ts["tier_index"])
        seq = int(self._get("checkin_seq") or 0) + 1
        self._set("checkin_seq", str(seq))
        self._set("last_checkin_at", str(now))
        proof = sha256_hex(canonical({"nonce": nonce, "seq": seq, "at": now}))
        self._audit(now, "checkin", {"seq": seq, "proof": proof,
                                     "cancelled_tiers": cancelled})
        if cancelled:
            self._audit(now, "false_alarm_cancelled",
                        {"tiers": cancelled, "proof": proof})
        # A fresh check-in re-arms every tier that has not been released.
        for ts in self._tier_states():
            if ts["status"] in ("cancelled", "armed"):
                self._set_tier(ts["tier_index"], "sealed", None, None, None)
        return {"ok": True, "seq": seq, "at": now, "at_iso": iso_utc(now),
                "timezone": "UTC", "synthetic": self.synthetic,
                "proof": proof, "cancelled_tiers": cancelled}

    # ---------- tier state ----------
    def _tier_states(self) -> list[dict]:
        states = []
        for i in range(len(self.tiers())):
            row = self.db.execute(
                "SELECT * FROM tier_state WHERE tier_index=?", (i,)).fetchone()
            if row is None:
                states.append({"tier_index": i, "status": "sealed",
                               "armed_at": None, "release_at": None,
                               "released_at": None})
            else:
                states.append({"tier_index": i, "status": row["status"],
                               "armed_at": row["armed_at"],
                               "release_at": row["release_at"],
                               "released_at": row["released_at"]})
        return states

    def _set_tier(self, i, status, armed_at, release_at, released_at):
        self.db.execute(
            "INSERT INTO tier_state(tier_index,status,armed_at,release_at,released_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(tier_index) DO UPDATE SET "
            "status=excluded.status, armed_at=excluded.armed_at, "
            "release_at=excluded.release_at, released_at=excluded.released_at",
            (i, status, armed_at, release_at, released_at))
        self.db.commit()

    # ---------- the tick: silence becomes escalation ----------
    def tick(self, now: float | None = None, simulate: bool = False) -> list[dict]:
        """Advance the machine to `now`. Returns events that fired.
        A tier arms when silence passes its threshold, then waits out its
        cooling-off window. Release happens only after both, and only if no
        check-in arrived in between (a check-in resets last_checkin_at and
        cancels pending tiers, so release can never race past it)."""
        now = self._guarded_now(now if now is not None else time.time())
        silence_h = (now - self.last_checkin_at()) / 3600.0
        events = []
        for i, tier in enumerate(self.tiers()):
            ts = self._tier_states()[i]
            if ts["status"] == "released":
                continue
            if ts["status"] == "sealed" and silence_h >= tier.silence_hours:
                armed_at = self.last_checkin_at() + tier.silence_hours * 3600
                release_at = armed_at + tier.cooling_off_hours * 3600
                self._set_tier(i, "pending", armed_at, release_at, None)
                ts = {"tier_index": i, "status": "pending",
                      "armed_at": armed_at, "release_at": release_at,
                      "released_at": None}
                ev = {"kind": "tier_armed", "tier_index": i, "tier": tier.name,
                      "at": armed_at, "at_iso": iso_utc(armed_at),
                      "release_at": release_at, "release_at_iso": iso_utc(release_at),
                      "timezone": "UTC",
                      "recipient": tier.recipient, "simulate": simulate}
                events.append(ev)
                self._audit(now, "tier_armed", ev)
            if ts["status"] == "pending" and now >= ts["release_at"]:
                # Final guard: silence must still cover threshold + cooling.
                if silence_h >= tier.silence_hours + tier.cooling_off_hours:
                    self._set_tier(i, "released", ts["armed_at"],
                                   ts["release_at"], now)
                    ev = {"kind": "tier_released", "tier_index": i,
                          "tier": tier.name, "at": now, "at_iso": iso_utc(now),
                          "timezone": "UTC",
                          "recipient": tier.recipient, "simulate": simulate}
                    events.append(ev)
                    self._audit(now, "tier_released", ev)
        return events

    def status(self, now: float | None = None) -> dict:
        now = self._guarded_now(now if now is not None else time.time())
        silence_s = max(0.0, now - self.last_checkin_at())
        tiers = []
        for i, tier in enumerate(self.tiers()):
            ts = self._tier_states()[i]
            opened = ts["status"] == "released"
            tiers.append({
                "tier_index": i, "name": tier.name, "recipient": tier.recipient,
                "silence_hours": tier.silence_hours,
                "cooling_off_hours": tier.cooling_off_hours,
                "status": ts["status"], "armed_at": ts["armed_at"],
                "armed_at_iso": iso_utc(ts["armed_at"]),
                "release_at": ts["release_at"],
                "release_at_iso": iso_utc(ts["release_at"]),
                "released_at": ts["released_at"],
                "released_at_iso": iso_utc(ts["released_at"]),
                # Contents are visible only after release. Before that, only
                # titles and hashes: proof of sealing without disclosure.
                "items": [{"title": c["title"],
                           "body": c["body"] if opened else None}
                          for c in tier.contents],
            })
        pending = [t for t in tiers if t["status"] == "pending"]
        if pending:
            state = "cooling_off"
        elif any(t["status"] == "released" for t in tiers):
            state = "released"
        elif silence_s / 3600 >= self.policy["checkin_interval_hours"]:
            state = "watch"
        else:
            state = "present"
        return {
            "state": state, "synthetic": self.synthetic, "now": now,
            "now_iso": iso_utc(now), "timezone": "UTC",
            "last_checkin_at": self.last_checkin_at(),
            "last_checkin_at_iso": iso_utc(self.last_checkin_at()),
            "checkin_seq": int(self._get("checkin_seq") or 0),
            "silence_hours": round(silence_s / 3600, 3),
            "checkin_interval_hours": self.policy["checkin_interval_hours"],
            "tiers": tiers,
            "manifest_root": self.manifest()["root_hash"],
            "manifest_valid": self.verify_manifest(),
            "audit_valid": self.verify_audit(),
        }


    # ---------- recipient code gate ----------
    # One code per tier, generated with at least 128 bits of entropy
    # (secrets.token_hex(16) or stronger). Only the SHA-256 hash of each
    # code is configured on the worker, in a per-tier environment
    # variable, so the tier 0 code cannot open tier 1 or 2. Codes carry
    # an expiry, and repeated failures lock the tier: 5 failures inside
    # one hour lock retrieval for that tier for one hour, even for the
    # correct code. A correct code resets the failure count.
    RECIPIENT_MAX_FAILURES = 5
    RECIPIENT_WINDOW_S = 3600.0
    RECIPIENT_LOCKOUT_S = 3600.0

    @staticmethod
    def generate_recipient_code() -> str:
        """128-bit recipient code. Shown to the recipient once, never stored."""
        return secrets.token_hex(16)

    def verify_recipient_code(self, tier_index: int, code: str,
                              expected_hash: str | None,
                              expires_at: float | None = None,
                              now: float | None = None) -> dict:
        now = self._guarded_now(now if now is not None else time.time())
        if not expected_hash:
            return {"ok": False,
                    "error": "recipient code is not configured for this tier"}
        if expires_at is not None and now > expires_at:
            return {"ok": False, "error": "recipient code has expired"}
        row = self.db.execute(
            "SELECT failures, window_start, locked_until "
            "FROM recipient_attempts WHERE tier_index=?",
            (tier_index,)).fetchone()
        failures = row["failures"] if row else 0
        window_start = row["window_start"] if row else now
        locked_until = row["locked_until"] if row else None
        if locked_until and now < locked_until:
            return {"ok": False,
                    "error": "too many failed attempts; retrieval locked",
                    "locked_until": locked_until,
                    "locked_until_iso": iso_utc(locked_until),
                    "timezone": "UTC"}
        if now - window_start > self.RECIPIENT_WINDOW_S:
            failures, window_start = 0, now
        if secrets.compare_digest(phrase_hash(code or ""), expected_hash):
            self.db.execute(
                "INSERT INTO recipient_attempts VALUES(?,0,?,NULL) "
                "ON CONFLICT(tier_index) DO UPDATE SET failures=0, "
                "window_start=excluded.window_start, locked_until=NULL",
                (tier_index, now))
            self.db.commit()
            return {"ok": True}
        failures += 1
        new_lock = (now + self.RECIPIENT_LOCKOUT_S
                    if failures >= self.RECIPIENT_MAX_FAILURES else None)
        self.db.execute(
            "INSERT INTO recipient_attempts VALUES(?,?,?,?) "
            "ON CONFLICT(tier_index) DO UPDATE SET "
            "failures=excluded.failures, window_start=excluded.window_start, "
            "locked_until=excluded.locked_until",
            (tier_index, failures, window_start, new_lock))
        self.db.commit()
        self._audit(now, "recipient_code_refused",
                    {"tier_index": tier_index, "failures": failures,
                     "locked": bool(new_lock), "box_touched": False})
        return {"ok": False, "error": "recipient code does not match",
                "failures": failures,
                "attempts_remaining": max(
                    0, self.RECIPIENT_MAX_FAILURES - failures)}

    # ---------- audit checkpoint ----------
    def checkpoint(self) -> dict:
        """Trusted checkpoint: manifest root plus audit head. Sealing
        stores this in Box, outside the worker database, so a worker
        that rewrites its local history cannot match the Box copy."""
        log = self.audit_log()
        return {"manifest_root": self.manifest()["root_hash"],
                "audit_head": log[-1]["hash"] if log else GENESIS,
                "audit_entries": len(log),
                "audit_valid": self.verify_audit(),
                "manifest_valid": self.verify_manifest(),
                "timezone": "UTC"}

    def verify_checkpoint(self, checkpoint: dict) -> bool:
        current = self.checkpoint()
        return (checkpoint.get("manifest_root") == current["manifest_root"]
                and checkpoint.get("audit_head") == current["audit_head"]
                and current["audit_valid"] and current["manifest_valid"])

    def tier_released(self, tier_index: int) -> bool:
        states = self._tier_states()
        return 0 <= tier_index < len(states) and states[tier_index]["status"] == "released"

    def update_policy(self, policy: dict, now: float | None = None) -> dict:
        now = self._guarded_now(now if now is not None else time.time())
        tiers = [Tier.from_dict(t) for t in policy["tiers"]]
        if not tiers:
            raise ValueError("at least one tier is required")
        thresholds = [t.silence_hours + t.cooling_off_hours for t in tiers]
        if thresholds != sorted(thresholds):
            raise ValueError("tiers must release in order")
        if any(t.silence_hours <= 0 or t.cooling_off_hours < 0 for t in tiers):
            raise ValueError("thresholds must be positive")
        self._set("policy", json.dumps(policy))
        for i in range(len(tiers)):
            self._set_tier(i, "sealed", None, None, None)
        manifest = self._reseal(now)
        self._audit(now, "policy_updated", {"root_hash": manifest["root_hash"]})
        return manifest


def simulate(policy: dict | None = None, days=(1, 3, 7, 30),
             checkin_days: tuple = ()) -> dict:
    """Run the real state machine on a synthetic clock. Nothing is released
    anywhere: the machine is in-memory and every event is flagged simulate.
    `checkin_days` (floats allowed) injects owner check-ins to prove
    false-alarm cancellation during cooling-off."""
    t0 = 1_800_000_000.0  # fixed synthetic epoch
    sv = StillValid(":memory:", policy=policy or default_policy(), synthetic=True)
    sv._set("last_checkin_at", str(t0))
    sv._set("last_seen_at", str(t0))
    sv._reseal(t0)
    timeline = [{"day": 0, "kind": "last_checkin", "at": t0,
                 "at_iso": iso_utc(t0), "timezone": "UTC",
                 "note": "Owner checks in. The clock starts."}]
    steps = sorted(set([float(d) for d in range(1, max(days) + 2)]
                       + [float(c) for c in checkin_days]))
    for day in steps:
        now = t0 + day * 86400
        # Tick first so a tier armed before the owner answers is pending
        # and therefore visibly cancelled by the check-in.
        for ev in sv.tick(now, simulate=True):
            timeline.append({"day": day, **ev})
        if day in [float(c) for c in checkin_days]:
            res = sv.checkin(sv.issue_challenge(now), "", now=now)
            timeline.append({"day": day, "kind": "checkin", "at": now,
                             "at_iso": iso_utc(now), "timezone": "UTC",
                             "cancelled_tiers": res.get("cancelled_tiers", []),
                             "note": "Owner answers. Pending releases cancel."})
    snapshots = [{"day": day, **simulate_snapshot(policy, day, checkin_days)}
                 for day in days]
    return {"timeline": timeline, "snapshots": snapshots,
            "audit_valid": sv.verify_audit(),
            "manifest_valid": sv.verify_manifest()}


def simulate_snapshot(policy, day, checkin_days=()):
    t0 = 1_800_000_000.0
    sv = StillValid(":memory:", policy=policy or default_policy(), synthetic=True)
    sv._set("last_checkin_at", str(t0))
    sv._set("last_seen_at", str(t0))
    sv._reseal(t0)
    steps = sorted(set([float(d) for d in range(1, int(day) + 1)]
                       + [float(c) for c in checkin_days if c <= day]))
    moment = None
    for d in steps:
        now = t0 + d * 86400
        sv.tick(now, simulate=True)
        if d in [float(c) for c in checkin_days]:
            before = sv.status(now)
            pending = [t for t in before["tiers"] if t["status"] == "pending"]
            res = sv.checkin(sv.issue_challenge(now), "", now=now)
            after = sv.status(now)
            moment = {
                "day": d, "at": now, "at_iso": iso_utc(now), "timezone": "UTC",
                "before_state": before["state"],
                "armed_tiers": [{"name": t["name"], "recipient": t["recipient"],
                                 "armed_at_iso": t["armed_at_iso"],
                                 "release_at_iso": t["release_at_iso"],
                                 "cooling_off_remaining_hours": round((t["release_at"] - now) / 3600, 1)}
                                for t in pending],
                "cancelled_tiers": res.get("cancelled_tiers", []),
                "after_state": after["state"],
                "packet_opened": any(t["status"] == "released" for t in after["tiers"]),
                "proof": res.get("proof"),
            }
    st = sv.status(t0 + day * 86400)
    snap = {"state": st["state"], "silence_hours": st["silence_hours"],
            "at": t0 + day * 86400, "at_iso": iso_utc(t0 + day * 86400),
            "timezone": "UTC",
            "tiers": [{"name": t["name"], "status": t["status"],
                       "recipient": t["recipient"]} for t in st["tiers"]]}
    if moment and float(day) == moment["day"]:
        snap["return_moment"] = moment
    return snap


# ---------- synthetic retrieval rehearsal (public demo only) ----------
# The public demo Sprite has no Box access, so it cannot fetch the real
# ciphertext. This rehearsal runs the same gates a recipient meets on
# the worker (release first, then the per-tier code, then decrypt) on a
# synthetic packet sealed with a demo-only key. It is labeled a
# rehearsal everywhere it surfaces. Real Box retrieval stays on the
# private worker; its evidence is the e2e run, not this screen.
REHEARSAL_CODES = ("first-call-demo", "sealed-packet-demo", "full-packet-demo")
_REHEARSAL_KEY = hashlib.sha256(
    b"still-valid public rehearsal key, synthetic only").digest()


def rehearsal_retrieve(policy: dict | None, tier_index: int,
                       recipient_code: str, day: float) -> dict:
    """Recipient-door rehearsal on a synthetic clock.

    `day` is days of owner silence. The tier must have armed and waited
    out its cooling-off before any code is even checked, mirroring the
    worker order. Wrong code is refused. The right code decrypts the
    synthetic packet sealed for this rehearsal."""
    tiers = [Tier.from_dict(t) for t in (policy or default_policy())["tiers"]]
    if not 0 <= tier_index < len(tiers):
        return {"ok": False, "rehearsal": True, "error": "unknown tier"}
    tier = tiers[tier_index]
    release_day = (tier.silence_hours + tier.cooling_off_hours) / 24
    base = {"rehearsal": True, "synthetic": True, "tier_index": tier_index,
            "tier": tier.name, "recipient": tier.recipient,
            "day": day, "release_day": release_day,
            "source": "synthetic rehearsal on the public demo Sprite, not Box"}
    if day < release_day:
        return {**base, "ok": False,
                "error": "too early. This tier is still sealed; "
                         "the cooling-off has not finished."}
    expected = REHEARSAL_CODES[tier_index] if tier_index < len(REHEARSAL_CODES) else None
    if not expected or not secrets.compare_digest(
            phrase_hash(recipient_code or ""), phrase_hash(expected)):
        return {**base, "ok": False,
                "error": "that code does not match this tier. Packet stays sealed."}
    plaintext = json.dumps(
        {"tier_index": tier_index, "tier": tier.name,
         "recipient": tier.recipient, "synthetic": True,
         "items": tier.contents}, sort_keys=True).encode()
    instance_id = new_packet_instance_id()
    blob = encrypt_packet(_REHEARSAL_KEY, plaintext,
                          packet_aad(tier_index, instance_id))
    opened = json.loads(decrypt_packet(
        _REHEARSAL_KEY, blob, packet_aad(tier_index, instance_id)))
    return {**base, "ok": True, "packet": opened,
            "packet_instance_id": instance_id,
            "ciphertext_sha256": sha256_hex(
                base64.b64decode(blob["ciphertext"])),
            "note": "Decrypted here, in the rehearsal. On the private "
                    "worker the same steps fetch the ciphertext from Box."}

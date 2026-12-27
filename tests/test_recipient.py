"""Recipient code gate and audit checkpoint: negative tests first."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from core import StillValid, phrase_hash  # noqa: E402

T0 = 1_800_000_000.0
H = 3600.0


def fresh():
    sv = StillValid(":memory:", synthetic=True)
    sv._set("last_checkin_at", str(T0))
    sv._set("last_seen_at", str(T0))
    return sv


class TestRecipientGate(unittest.TestCase):
    def test_code_entropy_and_hash_only(self):
        code = StillValid.generate_recipient_code()
        self.assertEqual(len(code), 32)  # 128 bits, hex
        self.assertNotEqual(code, StillValid.generate_recipient_code())
        sv = fresh()
        self.assertTrue(sv.verify_recipient_code(
            0, code, phrase_hash(code), now=T0)["ok"])

    def test_tier_isolation(self):
        sv = fresh()
        code0 = StillValid.generate_recipient_code()
        code1 = StillValid.generate_recipient_code()
        # Tier 0 code against tier 1 hash is refused, and vice versa.
        self.assertFalse(sv.verify_recipient_code(
            1, code0, phrase_hash(code1), now=T0)["ok"])
        self.assertFalse(sv.verify_recipient_code(
            0, code1, phrase_hash(code0), now=T0)["ok"])
        self.assertTrue(sv.verify_recipient_code(
            1, code1, phrase_hash(code1), now=T0)["ok"])

    def test_expiry_and_unconfigured_refused(self):
        sv = fresh()
        code = StillValid.generate_recipient_code()
        self.assertFalse(sv.verify_recipient_code(
            0, code, phrase_hash(code), expires_at=T0 - 1, now=T0)["ok"])
        self.assertFalse(sv.verify_recipient_code(
            0, code, None, now=T0)["ok"])
        self.assertTrue(sv.verify_recipient_code(
            0, code, phrase_hash(code), expires_at=T0 + H, now=T0)["ok"])

    def test_rate_limit_lockout_and_reset(self):
        sv = fresh()
        code = StillValid.generate_recipient_code()
        expected = phrase_hash(code)
        for i in range(5):
            res = sv.verify_recipient_code(0, "wrong", expected, now=T0 + i)
            self.assertFalse(res["ok"])
        # Locked: even the correct code is refused inside the lockout.
        locked = sv.verify_recipient_code(0, code, expected, now=T0 + 10)
        self.assertFalse(locked["ok"])
        self.assertIn("locked", locked["error"])
        self.assertTrue(locked["locked_until_iso"].endswith("Z"))
        # After the lockout hour the correct code works and resets count.
        self.assertTrue(sv.verify_recipient_code(
            0, code, expected, now=T0 + 2 * H)["ok"])
        res = sv.verify_recipient_code(0, "wrong", expected, now=T0 + 2 * H)
        self.assertEqual(res["attempts_remaining"], 4)
        # Lockout is per tier: tier 1 was never locked.
        self.assertTrue(sv.verify_recipient_code(
            1, code, expected, now=T0 + 10)["ok"])


class TestCheckpoint(unittest.TestCase):
    def test_checkpoint_survives_restart_and_catches_rewrite(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            sv = StillValid(path, synthetic=True)
            sv._set("last_checkin_at", str(T0))
            sv._set("last_seen_at", str(T0))
            sv.tick(T0 + 80 * H)
            checkpoint = sv.checkpoint()
            self.assertTrue(checkpoint["audit_valid"])
            sv.db.close()
            # Restart: same database, checkpoint still verifies.
            sv2 = StillValid(path, synthetic=True)
            self.assertTrue(sv2.verify_checkpoint(checkpoint))
            # Rewrite local history: chain and checkpoint both break,
            # because the trusted checkpoint lives outside this database
            # (in Box, stored at seal time).
            sv2.db.execute(
                "UPDATE audit SET kind='checkin' WHERE kind='tier_armed'")
            sv2.db.commit()
            self.assertFalse(sv2.verify_audit())
            self.assertFalse(sv2.verify_checkpoint(checkpoint))
            sv2.db.close()
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()


class TestRehearsalRetrieve(unittest.TestCase):
    """Public-demo recipient door: synthetic, labeled, same gate order."""

    def test_premature_refused_even_with_right_code(self):
        from core import rehearsal_retrieve
        res = rehearsal_retrieve(None, 0, "first-call-demo", day=3)
        self.assertFalse(res["ok"])
        self.assertTrue(res["rehearsal"])
        self.assertIn("not Box", res["source"])

    def test_wrong_code_refused_after_release(self):
        from core import rehearsal_retrieve
        res = rehearsal_retrieve(None, 0, "not-the-code", day=5)
        self.assertFalse(res["ok"])
        self.assertNotIn("packet", res)

    def test_right_code_decrypts_synthetic_packet(self):
        from core import rehearsal_retrieve
        res = rehearsal_retrieve(None, 0, "first-call-demo", day=5)
        self.assertTrue(res["ok"])
        self.assertTrue(res["packet"]["synthetic"])
        self.assertEqual(res["packet"]["items"][0]["title"],
                         "Please check on me")
        self.assertEqual(len(res["ciphertext_sha256"]), 64)

    def test_tier_isolation_and_release_days(self):
        from core import rehearsal_retrieve
        # Tier 0 code cannot open tier 1, even after tier 1 releases.
        self.assertFalse(rehearsal_retrieve(
            None, 1, "first-call-demo", day=10)["ok"])
        # Tier 1 code is premature on day 5, opens on day 9+.
        self.assertFalse(rehearsal_retrieve(
            None, 1, "sealed-packet-demo", day=5)["ok"])
        self.assertTrue(rehearsal_retrieve(
            None, 1, "sealed-packet-demo", day=10)["ok"])
        self.assertFalse(rehearsal_retrieve(
            None, 9, "first-call-demo", day=99)["ok"])

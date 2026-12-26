import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from core import StillValid, Tier, default_policy, simulate  # noqa: E402

T0 = 1_800_000_000.0
H = 3600.0


def fresh(policy=None):
    sv = StillValid(":memory:", policy=policy or default_policy(), synthetic=True)
    sv._set("last_checkin_at", str(T0))
    sv._set("last_seen_at", str(T0))
    sv._reseal(T0)
    return sv


class TestSilenceMachine(unittest.TestCase):
    def test_no_release_before_threshold_plus_cooling(self):
        sv = fresh()
        # Tier 1: arms 72h, releases 96h. At 95h it must still be sealed shut.
        sv.tick(T0 + 95 * H)
        st = sv.status(T0 + 95 * H)
        self.assertEqual(st["tiers"][0]["status"], "pending")
        self.assertIsNone(st["tiers"][0]["items"][0]["body"])

    def test_release_after_cooling_off(self):
        sv = fresh()
        events = sv.tick(T0 + 97 * H)
        self.assertIn("tier_released", [e["kind"] for e in events])
        st = sv.status(T0 + 97 * H)
        self.assertEqual(st["tiers"][0]["status"], "released")
        self.assertIsNotNone(st["tiers"][0]["items"][0]["body"])
        # Tier 2 (168h + 48h) must still be sealed at 97h.
        self.assertEqual(st["tiers"][1]["status"], "sealed")
        self.assertIsNone(st["tiers"][1]["items"][0]["body"])

    def test_checkin_cancels_false_alarm(self):
        sv = fresh()
        sv.tick(T0 + 80 * H)  # tier 1 pending, cooling off
        res = sv.checkin(sv.issue_challenge(T0 + 80 * H), "I am here", now=T0 + 80 * H)
        self.assertTrue(res["ok"])
        self.assertEqual(res["cancelled_tiers"], [0])
        # Even far in the future relative to the old silence, no release:
        # silence restarted at the check-in.
        sv.tick(T0 + 80 * H + 50 * H)
        st = sv.status(T0 + 130 * H)
        self.assertNotEqual(st["tiers"][0]["status"], "released")

    def test_replay_refused(self):
        sv = fresh()
        nonce = sv.issue_challenge(T0 + H)
        self.assertTrue(sv.checkin(nonce, "I am here", now=T0 + H)["ok"])
        again = sv.checkin(nonce, "I am here", now=T0 + 2 * H)
        self.assertFalse(again["ok"])

    def test_wrong_phrase_and_future_client_clock_refused(self):
        sv = fresh()
        self.assertFalse(sv.checkin(sv.issue_challenge(T0), "hello", now=T0)["ok"])
        res = sv.checkin(sv.issue_challenge(T0), "I am here", now=T0,
                         client_at=T0 + 10000)
        self.assertFalse(res["ok"])

    def test_clock_rollback_cannot_release_or_erase(self):
        sv = fresh()
        sv.tick(T0 + 80 * H)          # pending
        sv.tick(T0 + 10 * H)          # clock rolled back: must not release
        st = sv.status(T0 + 10 * H)
        self.assertEqual(st["tiers"][0]["status"], "pending")
        self.assertGreaterEqual(st["silence_hours"], 80)

    def test_tamper_detected(self):
        sv = fresh()
        self.assertTrue(sv.verify_manifest())
        m = copy.deepcopy(sv.manifest())
        m["tiers"][1]["items"][0]["item_hash"] = "f" * 64
        self.assertFalse(sv.verify_manifest(m))
        m2 = copy.deepcopy(sv.manifest())
        m2["tiers"][0]["silence_hours"] = 1  # quietly shorten the fuse
        self.assertFalse(sv.verify_manifest(m2))

    def test_audit_chain(self):
        sv = fresh()
        sv.tick(T0 + 100 * H)
        self.assertTrue(sv.verify_audit())
        sv.db.execute("UPDATE audit SET kind='checkin' WHERE kind='tier_released'")
        sv.db.commit()
        self.assertFalse(sv.verify_audit())

    def test_simulation_timeline(self):
        out = simulate(days=(1, 3, 7, 30))
        snaps = {s["day"]: s for s in out["snapshots"]}
        self.assertEqual(snaps[1]["state"], "watch")
        self.assertEqual(snaps[3]["tiers"][0]["status"], "pending")
        self.assertEqual(snaps[7]["tiers"][0]["status"], "released")
        self.assertEqual(snaps[7]["tiers"][1]["status"], "pending")
        self.assertEqual(snaps[30]["tiers"][2]["status"], "pending")
        self.assertTrue(out["audit_valid"] and out["manifest_valid"])

    def test_simulation_owner_returns(self):
        out = simulate(days=(7, 30), checkin_days=(3.5,))
        snaps = {s["day"]: s for s in out["snapshots"]}
        # Returned day 3 during cooling-off: by day 7 only 4 days of silence, nothing released.
        self.assertNotEqual(snaps[7]["tiers"][0]["status"], "released")
        kinds = [e["kind"] for e in out["timeline"]]
        self.assertIn("checkin", kinds)

    def test_policy_validation(self):
        sv = fresh()
        bad = default_policy()
        bad["tiers"] = [Tier("Late", 720, 0, "B", []).to_dict(),
                        Tier("Early", 24, 0, "A", []).to_dict()]
        with self.assertRaises(ValueError):
            sv.update_policy(bad)


if __name__ == "__main__":
    unittest.main()

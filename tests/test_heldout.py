"""Held-out adversarial scenarios: thresholds and attack shapes that were
not used while writing core.py. The invariant under test is absolute:
zero false releases. A tier may release only after silence >= threshold +
cooling-off with no intervening check-in.
"""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from core import StillValid, Tier  # noqa: E402

T0 = 1_750_000_000.0
H = 3600.0


def policy(tiers):
    return {"owner_label": "held-out owner", "checkin_interval_hours": 12,
            "tiers": [Tier(n, s, c, r, [{"title": f"{n} item", "body": "synthetic"}]).to_dict()
                      for n, s, c, r in tiers]}


class TestHeldOut(unittest.TestCase):
    def test_randomized_no_false_release(self):
        rng = random.Random(20261226)
        false_releases = 0
        releases = 0
        for trial in range(300):
            n = rng.randint(1, 4)
            thresholds = sorted(rng.sample([6, 18, 40, 90, 200, 500, 1000], n))
            tiers = [(f"T{i}", t, rng.choice([0, 2, 12, 36]), f"Person {i}")
                     for i, t in enumerate(thresholds)]
            # Keep release order valid for policy validation.
            tiers.sort(key=lambda x: x[1] + x[2])
            sv = StillValid(":memory:", policy=policy(tiers), synthetic=True)
            sv._set("last_checkin_at", str(T0))
            sv._set("last_seen_at", str(T0))
            sv._reseal(T0)
            last_checkin = T0
            now = T0
            for step in range(rng.randint(5, 40)):
                now += rng.choice([1, 5, 13, 30, 100]) * H
                action = rng.random()
                if action < 0.25:  # owner answers
                    res = sv.checkin(sv.issue_challenge(now), "I am here", now=now)
                    if res["ok"]:
                        last_checkin = now
                elif action < 0.35:  # replay / forgery attempts
                    sv.checkin("deadbeef" * 4, "I am here", now=now)
                    sv.checkin(sv.issue_challenge(now), "I am here",
                               now=now, client_at=now + 99999)
                events = sv.tick(now)
                silence_h = (now - last_checkin) / H
                for ev in events:
                    if ev["kind"] == "tier_released":
                        releases += 1
                        tier = tiers[ev["tier_index"]]
                        if silence_h < tier[1] + tier[2] - 1e-9:
                            false_releases += 1
            self.assertTrue(sv.verify_audit())
            self.assertTrue(sv.verify_manifest())
        self.assertEqual(false_releases, 0)
        self.assertGreater(releases, 0)  # the machine does fire when it should

    def test_zero_cooling_off_still_needs_threshold(self):
        sv = StillValid(":memory:", policy=policy([("Fast", 10, 0, "A")]),
                        synthetic=True)
        sv._set("last_checkin_at", str(T0)); sv._set("last_seen_at", str(T0))
        sv._reseal(T0)
        self.assertEqual(sv.tick(T0 + 9 * H), [])
        kinds = [e["kind"] for e in sv.tick(T0 + 10 * H)]
        self.assertIn("tier_released", kinds)

    def test_checkin_at_exact_release_moment_wins(self):
        sv = StillValid(":memory:", policy=policy([("Edge", 48, 24, "A")]),
                        synthetic=True)
        sv._set("last_checkin_at", str(T0)); sv._set("last_seen_at", str(T0))
        sv._reseal(T0)
        sv.tick(T0 + 50 * H)  # pending
        res = sv.checkin(sv.issue_challenge(T0 + 72 * H), "I am here",
                         now=T0 + 72 * H)
        self.assertEqual(res["cancelled_tiers"], [0])
        events = sv.tick(T0 + 72 * H)
        self.assertNotIn("tier_released", [e["kind"] for e in events])


if __name__ == "__main__":
    unittest.main()

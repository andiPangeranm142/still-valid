"""Daily automation entry point for the worker Sprite.

Wakes once a day, advances the silence machine, and if a tier released,
seals the updated manifest into Box. Then the Sprite sleeps again.
Run by sprite-env automation; also safe to run by hand.
"""
import json
import os

from core import StillValid

DB = os.environ.get("STILL_VALID_DB", "/home/sprite/still-valid.db")


def main():
    sv = StillValid(DB, synthetic=False)
    events = sv.tick()
    result = {"events": events, "state": sv.status()["state"],
              "silence_hours": sv.status()["silence_hours"]}
    if any(e["kind"] == "tier_released" for e in events):
        os.environ["STILL_VALID_MODE"] = "worker"
        import app
        app.SV = sv
        result["box_seal"] = app.box_seal()
    print(json.dumps(result))


if __name__ == "__main__":
    main()

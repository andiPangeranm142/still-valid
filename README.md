# Still Valid

**The agent that prepares your family for the day you cannot answer.**

Check in to prove you are still here. Go silent past the thresholds you
set, and Still Valid releases encrypted sealed packets from Box to the
people you trust, in stages, each after a cooling-off window one check-in
can cancel.

Fly.io Hack-mas 2026. Deterministic, no LLM, no paid services, Python
standard library only. The interface is a vigil: a dark stage, one glowing
sealed letter, a crimson wax seal that presses in when presence is proven.
See DESIGN.md.

## The mechanism

1. **Check-in.** Presence is proven with a one-time challenge nonce plus a
   private phrase. The phrase is never shown in code, UI, or the public demo:
   the private worker holds only its SHA-256 hash (`STILL_VALID_PHRASE_SHA256`
   environment variable) and refuses check-ins until it is configured. The
   public demo records labeled synthetic proof with no phrase at all, so a
   judge can rehearse the flow without learning anything that unlocks the
   worker. Replays are refused; a client clock ahead of the server is refused.
2. **Silence ladder.** Each tier arms when silence passes its threshold
   (default: 3 days, 7 days, 30 days), then waits out a cooling-off window
   (24h, 48h, 72h). Release requires threshold **and** cooling-off, with no
   check-in in between.
3. **False-alarm cancel.** A check-in during cooling-off cancels every
   pending tier and records cryptographic proof in the audit chain.
4. **Sealed packets.** Every packet item is committed into one SHA-256 hash
   chain in tier order. Before release you can see titles and hashes, never
   bodies. Editing anything sealed breaks the chain.
5. **Append-only audit.** Check-ins, armings, cancellations, and releases
   are hash-chained. History cannot be quietly rewritten.
6. **Clock guard.** Time never runs backwards inside the machine: a rolled
   back clock cannot release a tier early or erase silence.

## Two Sprites, one key

- `still-valid-demo`. public demo, synthetic labeled people and packets,
  **restricted from Box** by connector access policy.
- `still-valid-worker`. private, the only Sprite on the Box connector
  policy (name prefix). It encrypts every tier packet, stores the ciphertext and the hash-chained
  manifest in Box through the Sprites connector gateway, and reads both
  back to verify hashes and decryption. Box holds ciphertext and proof,
  never plaintext; the packet key stays in the worker environment. After a
  tier releases, the recipient retrieves the packet with their per-tier
  recipient code; the worker downloads the ciphertext from Box and
  decrypts it. Premature and wrong-code retrieval are refused. The Box
  OAuth token never enters either Sprite. Box Sign is never used.
- The Proof page carries a recipient-door rehearsal: pick a tier, a day of
  silence, and type the labeled synthetic code. Too early is refused, a wrong
  code is refused, the right code after release decrypts the synthetic packet
  on the demo Sprite. It is a rehearsal, not Box retrieval; the demo has no
  Box access and says so on screen.
- A daily automation wakes the worker, ticks the silence machine, and lets
  it sleep again. State lives in SQLite on the Sprite disk.

## Run it

```bash
python3 -m unittest discover -s tests   # 28 tests, incl. held-out adversarial
STILL_VALID_MODE=demo STILL_VALID_DB=/tmp/sv.db PORT=8080 python3 app.py
./deploy.sh                              # both Sprites + automation + URLs
```

## Proof

- 28/28 tests pass locally and on both Sprites, including 300 randomized
  held-out scenarios with **0 false releases**, tamper detection, replay
  refusal, and clock-rollback handling.
- The simulation in the UI runs the real state machine on a synthetic clock
  (day 1 / 3 / 7 / 30, plus an owner-returns-during-cooling-off scenario).
- In this build every person and packet is synthetic and labeled. No real
  trusted person is contacted.

All timestamps are UTC and say so: API, audit, manifest, and simulation
payloads carry ISO 8601 `*_iso` fields ending in `Z` plus `"timezone": "UTC"`,
and the UI renders every date with an explicit `UTC` suffix. The rehearsal
"Owner returns on day 3.5" opens on the day 3.5 snapshot, which shows the
armed tier, the cooling-off time remaining, the cancelling check-in proof,
and that the packet never opened.

## Encryption and key custody

Packet contents are encrypted on the private worker before upload, with
Python standard library only. Construction: an HMAC-SHA256 keystream in
counter mode (a fresh 128-bit random nonce per packet) with
encrypt-then-MAC. The MAC covers a domain label, the tier as associated
data, the nonce, and the ciphertext, so a packet cannot be replayed as a
different tier and any tampering fails authentication before decryption.
The 256-bit packet key lives only in the worker environment
(`STILL_VALID_PACKET_KEY_HEX`). It is never in Box, never on the public
demo, and never in this repository. Box holds ciphertext and proof only.
Honest limit: this is a hand-rolled stdlib construction, chosen because
the build allows no third-party packages. It is authenticated and tested,
but it is not a substitute for a vetted AEAD library in production.

## Recipient codes

Each tier has its own recipient code with at least 128 bits of entropy,
generated with `secrets.token_hex(16)` and shown to the recipient once.
Only the SHA-256 hash is configured on the worker, one environment
variable per tier (`STILL_VALID_RECIPIENT_SHA256_TIER0` and so on), with
an optional per-tier expiry (`STILL_VALID_RECIPIENT_EXPIRES_TIER0`, epoch
seconds UTC). Tier isolation is enforced by construction and by test: the
tier 0 code cannot open tier 1 or 2. Five failed attempts inside one hour
lock retrieval for that tier for one hour, even for the correct code; a
correct code resets the count. The code authorizes retrieval only. It is
not the decryption key: decryption happens on the worker with the packet
key, after the tier has released and the code has verified.

## Audit integrity and the trusted checkpoint

The manifest root and the audit head form a checkpoint. Sealing stores
that checkpoint in Box, outside the worker database. A compromised worker
could rewrite its local SQLite history and recompute a self-consistent
chain, but it cannot make that rewritten history match the checkpoint
already anchored in Box. Restarting the worker does not weaken this:
verification after restart, and detection of a rewritten audit row after
restart, are covered by tests. Honest limit: events after the last seal
are only as trustworthy as the worker until the next checkpoint is sealed
into Box.

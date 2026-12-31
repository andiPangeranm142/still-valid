# Still Valid

**The agent that prepares your family for the day you cannot answer.**

Check in to prove you are still here. Go silent past the thresholds you
set, and Still Valid releases encrypted sealed packets from Box to the
people you trust, in stages, each after a cooling-off window one check-in
can cancel.

Live demo: https://still-valid-demo-camjo.sprites.app
Recipient gateway: https://still-valid-recipient-camjo.sprites.app
Evidence: https://still-valid-recipient-camjo.sprites.app/evidence
Source: https://github.com/andiPangeranm142/still-valid
Release: https://github.com/andiPangeranm142/still-valid/releases/tag/v1.0.0-hackmas
Video: https://youtu.be/DEibvwVrJJ8
Demo post (Reddit): https://www.reddit.com/r/SideProject/comments/1ywqeqz/still_valid_the_agent_that_acts_when_its_owner/
Demo post (LinkedIn): https://www.linkedin.com/feed/update/urn:li:activity:7543772632438210560/
Demo post (X): https://x.com/vorzaraxyz/status/2138037212084371966

Fly.io Hack-mas 2026. Deterministic, no LLM, no paid services, Python, plus the maintained
`cryptography` package for packet encryption. The interface is a vigil: a dark stage, one glowing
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

## Three Sprites, one key

- `still-valid-demo`. public demo, synthetic labeled people and packets,
  **restricted from Box** by connector access policy.
- `still-valid-worker`. private, the only Sprite on the Box connector
  policy (name prefix). It encrypts every tier packet, stores the ciphertext and the hash-chained
  manifest in Box through the Sprites connector gateway, and reads both
  back to verify hashes and decryption. Box stores encrypted packet
  payloads alongside the hash-chained manifest; the packet key stays in
  the worker environment. After a
  tier releases, the recipient retrieves the packet with their per-tier
  recipient code; the worker downloads the ciphertext from Box and
  decrypts it. Premature and wrong-code retrieval are refused. The Box
  OAuth token never enters either Sprite. Box Sign is never used.
- The Proof page carries a recipient-door rehearsal: pick a tier, a day of
  silence, and type the labeled synthetic code. Too early is refused, a wrong
  code is refused, the right code after release decrypts the synthetic packet
  on the demo Sprite. It is a rehearsal, not Box retrieval; the demo has no
  Box access and says so on screen.
- `still-valid-recipient`. public recipient gateway. No Box access, no
  packet key, one page and one request shape. It forwards retrieval to
  the worker's internal `retrieve` service over a Sprites service grant
  (source label `role=recipient`, target label `role=worker`, service
  `retrieve` only). A recipient outside the Fly organization opens
  https://still-valid-recipient-camjo.sprites.app and enters their code;
  no Fly login. The worker still decides release and code, downloads the
  ciphertext from Box, and decrypts. The gateway can ask, it cannot decide.
- Public proof, no code needed:
  https://still-valid-recipient-camjo.sprites.app/evidence shows the
  manifest hash chain and root, each Box ciphertext object with name,
  size, and SHA-256, and each tier's release status, read back from Box
  by the worker. The exact manifest and ciphertext files download from
  there, and the page hashes them in your browser against the manifest.
  Retrieval returns the Box file hash and item hashes, so an opened
  packet can be matched to the manifest by anyone. No plaintext, key,
  or recipient code appears on the evidence surface. The page also
  shows each Box file ID, the deployment shape and service grant, and
  recent retrieval refusals from the worker audit log, which record
  that Box was not touched. The manifest root and Box object hashes
  are anchored in `docs/evidence/ANCHOR.json` in this repo, so they
  can be checked against a timestamped public commit, not only
  against the live page. The evidence page also publishes the Box
  folder and object metadata export (`docs/evidence/box-objects.json`):
  folder and file IDs, Box SHA-1 values that match the downloaded
  bytes, sizes, and timestamps. The folder holds synthetic
  ciphertext and manifests only, scanned before any sharing. See
  the objects in Box directly, view and download only, anyone with
  the link, no password, no expiry, no login:
  https://app.box.com/s/a5ux7b5is8s8ibm0plva16tdat3b4ygt
- A daily automation wakes the worker, ticks the silence machine, and lets
  it sleep again. State lives in SQLite on the Sprite disk.

## Run it

```bash
pip install -r requirements.lock
python3 -m unittest discover -s tests   # 42 tests, incl. held-out adversarial
STILL_VALID_MODE=demo STILL_VALID_DB=/tmp/sv.db PORT=8080 python3 app.py
./deploy.sh                              # three Sprites + grant + automation + URLs
```

## Verify the release yourself

One record binds source, dependencies, artifact, deployments, and
tests: `docs/evidence/RELEASE_ATTESTATION.json` (full source commit,
`requirements.lock` hash, build artifact SHA-256 over the exact
bundled source, three Sprite deployments, release id, test result
bound to the commit). The downloadable bundle
`docs/evidence/EVIDENCE_BUNDLE.json` carries the manifest, anchor
root, ciphertext hashes, Box object ids, the five outside
authorization cases, and the audit rejection record.

```bash
git clone https://github.com/andiPangeranm142/still-valid
cd still-valid
pip install -r requirements.lock
python3 docs/evidence/verify_evidence.py          # offline checks
python3 docs/evidence/verify_evidence.py --live   # plus live API
```

Stay on master when verifying. The attestation record names a
`source_commit`, and the record itself is committed in an
evidence-only commit after that source commit, so checking out
`source_commit` shows the previous record, not the current one.
The attested artifact files are identical in both trees, which is
what the verifier recomputes. To inspect the attested source
without leaving master, use `git show <source_commit>:gateway.py`
with the full hash from the record.

## Proof

- 42 tests pass, including 300 randomized
  held-out scenarios with **0 false releases**, tamper detection, replay
  refusal, and clock-rollback handling.
- The simulation in the UI runs the real state machine on a synthetic clock
  (day 1 / 3 / 7 / 30, plus an owner-returns-during-cooling-off scenario).
- In this build every person and packet is synthetic and labeled. No real
  trusted person is contacted.

All timestamps are UTC and say so, in the API, audit, manifest, and UI.

## Security

Packets are encrypted on the worker before upload with ChaCha20-Poly1305
AEAD; Box stores encrypted packet payloads alongside the hash-chained
manifest. Recipient codes are per tier, hashed on the worker, and lock out after repeated failures. The audit checkpoint is
sealed into Box so a rewritten local history will not match it.

The full model, including what is not protected, is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The short version: the
private worker is the trust boundary. Compromise it and the packets are
compromised. We say so plainly rather than claim otherwise.

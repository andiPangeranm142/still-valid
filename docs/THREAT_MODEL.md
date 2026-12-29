# Threat model

Still Valid protects sealed packets until silence, cooling-off, and a
recipient code all line up. It does not protect against a compromised
private worker. That worker is the trust boundary: it holds the packet
key, checks the codes, and decides when a tier has released. Anyone who
controls it controls the packets. This is not end-to-end encryption
against the worker, and we do not claim it is.

## Who we defend against

| Attacker | What they try | What stops them |
| --- | --- | --- |
| Stranger on the public demo | Read a packet, reach Box | Demo data is synthetic and labeled. The demo Sprite has no Box access under the connector policy. |
| Stranger on the recipient gateway | Reach Box, open a packet, call worker endpoints | The gateway has no Box access and no packet key. It forwards retrieval and the read-only evidence surface over a service grant to the worker internal retrieve service, which exposes those alone. Release and code checks run on the worker before Box is touched. |
| Stranger on the evidence page | Learn packet contents from the public proof | Evidence publishes titles, hashes, ciphertext objects, and release status only. Packet bodies, the packet key, and recipient codes never appear. In this build the people and packets are synthetic and labeled, so titles reveal nothing real. |
| Impatient recipient | Open a tier before it releases | Release needs the silence threshold and the full cooling-off. Early retrieval is refused. |
| Recipient with the wrong tier code | Use a tier 0 code on tier 1 | Codes are per tier, and the tier is bound into the packet MAC. A tier 0 code cannot open another tier. |
| Code guesser | Brute force a recipient code | Codes carry at least 128 bits of entropy. Only SHA-256 hashes sit on the worker. Five failures inside an hour lock that tier for an hour. |
| Replay attacker | Resend an old check-in to fake presence | Check-in challenges are single-use nonces. Replays and future client clocks are refused. |
| Clock tamperer | Roll time back to erase silence or force release | The state machine clock never runs backwards. A rolled back clock cannot release a tier or hide silence. |
| Box reader | Read packets straight from Box | Box stores encrypted packet payloads alongside the hash-chained manifest. The packet key stays in the worker environment. |
| History rewriter | Edit the local database to fake events | The manifest root and audit head are sealed into Box as a checkpoint. A rewritten local history will not match it. |

## What is protected

- Packet bodies stay sealed before their tier releases. Titles and
  hashes are visible, bodies are not.
- Tampering is detected. Editing a sealed item breaks the hash chain.
  Editing ciphertext fails authentication before decryption.
- Presence cannot be faked by replaying an old check-in.
- One check-in during cooling-off cancels every pending tier, and the
  cancel is recorded in the audit chain.

## What is not protected

- A compromised worker. It holds the key and makes release decisions,
  so worker compromise means packet compromise. Keep it private, keep
  its environment secret, and treat its compromise as total.
- An identity that controls both the worker and the Box checkpoint. The
  checkpoint catches a local rewrite measured against a trusted anchor.
  Whoever can rewrite the worker and reseal a matching checkpoint can
  present a consistent false history. The checkpoint raises the bar; it
  does not remove trust in whoever runs the worker and the Box account.
- Events after the last seal. They are only as trustworthy as the
  worker until the next checkpoint lands in Box.
- Proof from the public surface alone. The sealed objects can now
  be seen directly in Box by anyone through the public view-only
  shared link, anyone with the link, no password, no expiry:
  https://app.box.com/s/a5ux7b5is8s8ibm0plva16tdat3b4ygt
  The folder was scanned before sharing: synthetic ciphertext and
  manifests only. Together with the evidence page, Box file IDs,
  Box SHA-1 metadata export, hashes, repo anchor, deployment
  shape, and refusal audit, that proves the objects sit in Box.
  What it still does not prove: that the running worker is exactly
  the published code, or that a refusal truly happened before a
  Box call. The audit log is worker-written. Those remain operator
  claims, stated as such on the evidence page.
- The Box account itself. The connector can reach the whole account, so
  the account is dedicated to this project. Folder scope is an
  application boundary, not a credential boundary.
- A recipient who shares their code or the opened packet. Once a tier
  releases to the right code, the contents are theirs to copy.

## Recipient codes, delivery, and lockout

Each tier gets its own code, generated with `secrets.token_hex(16)` and
shown once. Deliver it to the recipient through a channel separate from
retrieval: in person, or a different service than the one they will use
to open the packet. Never send the code alongside the packet link, and
never store the plain code on the worker. The worker keeps only the
SHA-256 hash, with an optional per-tier expiry.

Five failed attempts inside an hour lock retrieval for that tier for one
hour, even for the correct code. That lockout is deliberate: it slows
guessing without punishing one typo forever. A locked-out recipient
waits out the hour, or the owner issues a fresh code for that tier and
delivers it separately again. Issuing a fresh code replaces the old
hash, so the old code stops working. Recovery never bypasses the code
check, the tier check, or the release timing.

The code authorizes retrieval only. It is not the decryption key.
Decryption happens on the worker, after release, with the packet key.

## Encryption, and its limits

Packets are encrypted on the worker with ChaCha20-Poly1305 AEAD from
the maintained `cryptography` package: a fresh 96-bit random nonce per
packet, tier and a fresh per-instance packet identity as associated
data. The instance identity is generated at every seal and stored in
the public packet envelope in Box; it is not a secret. A fresh nonce
per packet means the same plaintext never produces the same
ciphertext, and a packet cannot be replayed as a different tier or as
another instance of the same tier. Tamper, wrong-key, wrong-tier, and
cross-instance cases are tested. Packets sealed before this migration used
a stdlib construction and still decrypt; new seals are always AEAD.

Honest limit: a vetted algorithm is not a security review of this
system. Key custody still concentrates on the worker, and no
independent audit has reviewed the whole path.

## Box token expiry: fail closed

The Box OAuth token never enters any Sprite; the Sprites connector
gateway holds it and attaches it only for still-valid-worker. If that
token expires or the connector is unreachable, every Box call from the
worker fails with an error and the worker treats it as a hard stop:
no packet is released from a cached or partial copy, no seal is
reported stored without a read-back hash match, and retrieval returns
an error instead of plaintext. Authorization order makes this safe by
construction: release timing and recipient code are checked before
Box is touched, so an expired token can only delay a legitimate
retrieval, never widen access. Recovery is reconnecting the Box
connector for still-valid-worker with the same scope; no code change,
no new key, and the sealed objects in Box are untouched by the outage.
This was observed live on 2026-12-28: the token expired, seal and
retrieve failed closed, reconnect restored service, and the resealed
objects read back with matching hashes.

## Seal versions: v2 only, no downgrade

New seals are always format v2, ChaCha20-Poly1305. There is no code
path that produces a v1 packet: encrypt_packet has no version
parameter and always returns v2. Version 1 exists only as a
decrypt-only legacy reader for packets sealed before the migration.
Relabeling a v2 blob as v1 fails its MAC check, relabeling a v1 blob
as v2 fails AEAD tag verification, and any other version value is
refused outright. Downgrade is therefore not a configuration choice
an attacker or operator can make; it is unrepresentable in the seal
path and rejected in the open path. Explicit tests cover all three.

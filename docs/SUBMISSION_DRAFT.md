# Hack-mas submission draft (do not submit without Andi's word)

Deadline: 2 Jan 2027 14:59 WIB. Form needs code link, demo link, short
description, plus a public demo post tagging @flydotio.

## Description

Still Valid is the agent that prepares your family for the day you cannot
answer. The owner checks in periodically to prove they are still here. If
silence passes the thresholds the owner set, the agent escalates in stages:
a first call after 3 days, a sealed packet after 7, the full packet after
30. Each tier waits out a cooling-off window that one check-in cancels as a
false alarm, with proof in a hash-chained audit log. Packet contents are
committed into a SHA-256 hash chain, so tampering is detectable and nothing
opens before its time.

It runs as two Sprites with one codebase. The public demo is synthetic and
restricted from Box by connector policy. The private worker is the only
Sprite allowed to use the Box connector; it encrypts each tier packet, stores ciphertext and manifest in
Box through the gateway, reads them back to verify hash and decryption, while the Box
token never enters a Sprite. A daily automation wakes the worker, ticks the
silence machine, and lets it sleep. Deterministic, no LLM, no paid services.
19 tests pass, including 300 randomized held-out scenarios with zero false
releases.

## Links to fill at submit time

- Demo: https://still-valid-demo-camjo.sprites.app (public, synthetic)
- Code: pending Andi's approval to publish the repository
- Demo post: pending Andi's approval, tag @flydotio

## Honest limits to keep in the copy

- Every person and packet in this build is synthetic and labeled; no real
  trusted person is contacted.
- The Box connector can reach the whole Box account, so the account is
  dedicated to this project and code only touches the Still Valid folders.
- Packet bodies are encrypted on the worker and stored as ciphertext in
  Box beside the hash-chained manifest; Box never holds plaintext. After a
  tier releases, the recipient retrieves with a recipient code and the
  worker decrypts the Box ciphertext.

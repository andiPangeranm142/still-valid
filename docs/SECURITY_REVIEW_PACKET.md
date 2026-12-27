# Independent security review packet

Prepared for an outside reviewer (maskur ramadhan, operator proof, not an
adopter). This is a review packet, not a professional audit, and it does
not claim one. Every finding below states its evidence and remediation
status from the public release. Synthetic proof instance throughout.

Release under review: see `docs/evidence/RELEASE_ATTESTATION.json` and
`docs/evidence/verify_evidence.py --live` (all checks pass).

## Outside review record, 28 December 2026

Alana, the outside operator agent for maskur ramadhan, reviewed all
seven areas in this packet on 28 December 2026: nonce management,
associated data, legacy v1 handling, recipient isolation, service
grant, key custody, and audit checkpoint. The review found no failure
within the synthetic proof scope. It is an outside operator review,
not a professional audit, and it does not claim to be one.

One real finding came out of that review: the AEAD associated data
bound the tier only, not the individual packet instance. A ciphertext
could not move across tiers, but its identity was not bound to the
specific packet instance it was sealed as.

Remediation: associated data now binds tier and a fresh per-instance
packet identity generated at every seal and stored in the public
packet envelope. Packets were resealed in Box, the manifest and anchor
were regenerated, and tier- and instance-isolation tests cover the
binding. Recheck after remediation: `verify_evidence.py --live`
reports ALL PASS across 16 checks, and the test suite passes 42/42.

This review is separate from the five-case recipient test by maskur
ramadhan recorded in `docs/evidence/final-recipient-test.json`. That
test exercises the gateway authorization path; this review examines
the security boundary. Neither is adopter validation, and neither is
a professional audit.

## 1. Nonce management
Finding: seal format v2 uses ChaCha20-Poly1305 from the maintained
`cryptography` package with a fresh 96-bit random nonce per packet.
Status: remediated. The earlier custom HMAC counter-mode construction
no longer seals anything. Evidence: `core.py`, verifier checks
"new seal is v2 ChaCha20-Poly1305" and "v2 packet opens".

## 2. Associated data
Finding: tier and a fresh per-instance packet identity are bound as
AEAD associated data. The instance identity is generated at every
seal and stored in the public packet envelope, so a ciphertext moved
to another tier, or presented as another instance of the same tier,
fails authentication.
Status: remediated, resealed in Box, and covered by tier- and
instance-isolation tests in the 42-test suite and the verifier check
"v2 packet opens only for its tier and instance".

## 3. Legacy v1 blobs
Finding: v1 is a decrypt-only legacy reader for packets sealed before
the AEAD migration. No code path produces v1. Relabeling a v2 blob as
v1, or an unknown version, is refused.
Status: remediated. Evidence: verifier checks "v2 relabeled v1
refused" and "unknown version refused".

## 4. Recipient isolation
Finding: one 128-bit recipient code per tier; only its SHA-256 hash is
configured on the worker, with per-tier expiry and a one-hour lockout
after five failures in an hour. Authorization is separate from the
decryption key: the code never decrypts, it only authorizes.
Status: remediated. Evidence: final external test
`docs/evidence/final-recipient-test.json`, five cases pass, including
cross-tier refusal.

## 5. Service grant
Finding: the public recipient gateway has no Box connector and no
packet key. It reaches the private worker only through a restricted
service grant to the internal retrieve service, which exposes retrieval
and read-only evidence alone. Release and code checks run on the worker
before Box is touched; refusals are audit-logged with Box untouched.
Status: remediated. Evidence: evidence page grant configuration and
audit events.

## 6. Key custody
Finding: the 256-bit packet key exists only in the private worker
environment. Neither the demo nor the gateway holds it. Custody still
concentrates on the worker; a compromised worker is outside the model.
Status: accepted limit, stated plainly. No end-to-end claim against a
compromised worker is made anywhere in this release.

## 7. Audit checkpoint
Finding: manifest root and audit head are sealed into Box as a
checkpoint and anchored in the public repository. A rewritten local
history will not match the anchor. Whoever controls both worker and
checkpoint could reseal a consistent false history; events after the
last checkpoint are only as strong as the worker until the next seal.
Status: partially remediated, residual limit stated. Evidence:
`docs/evidence/ANCHOR.json`, anchor shown in full on the evidence page
with MATCH per item.

## Open items for the reviewer
- No professional cryptographic audit has been performed.
- Proof instance, people, and packets are synthetic; outside evidence
  is operator proof, not adopter validation.
- Box token expiry fails closed; retrieval pauses rather than opening.

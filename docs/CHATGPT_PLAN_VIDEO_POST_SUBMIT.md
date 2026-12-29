# Still Valid (Fly.io Hack-mas 2026): ChatGPT plan for video, post, and submission

Status: prepared only. Do not record, publish, post, or submit until Andi
Pangeran Maulana gives the explicit word for each step.

Source of this plan: the ChatGPT strict-assessment loop only (83, then 86,
then 91 out of 100). ChatGPT called the build a serious podium contender,
not a proven winner. No Gemini opinion is used as a basis for changes.

## Verification note, including the cache problem

- Release attestation `sv-e607046` binds three Sprites (public demo,
  public recipient gateway, private worker), ChaCha20-Poly1305 sealing,
  the recipient gateway, 42 tests, 300 held-out scenarios, and 0 false
  releases: `docs/evidence/RELEASE_ATTESTATION.json`.
- Final recipient test against the attested release passed five cases:
  gateway opens without Fly login (200), premature tier 1 refused (403),
  wrong tier 0 code refused (403), tier 0 code against tier 1 refused
  (403), correct tier 0 code after release opens the Box packet (200):
  `docs/evidence/final-recipient-test.json`.
- A fetched copy of the public README (crawl stamped 2026-12-27 19:30 UTC)
  already showed "Three Sprites, one key", the recipient gateway, and
  ChaCha20-Poly1305 through the `cryptography` package, but still showed
  an older test count. That is a stale crawl, the same cache problem that made
  ChatGPT score an old reading at 79 before the complete change list was
  sent. The fetched demo text likewise returned only the hero surface.
- Synchronization gate before recording: freeze one release and make
  README, demo Proof, gateway, evidence page and API, Box link, repo,
  tagged release, attestation, video, post, and submission description
  state the same test count, architecture, and links. If the code changes
  after `sv-e607046`, re-run the tests and re-attest; never mix counts.

## Video: 90 seconds, second by second

Format: phone-width recording of the real surfaces, English narration in
Andi's voice, burned-in English subtitles synced to the narration, minimal
on-screen text. About 175 narration words with deliberate pauses on the
proof beats. Every person and packet shown is synthetic and labeled.
Recipient codes are always masked on screen.

| Time | Shot | Narration (locked text) | On-screen text |
| --- | --- | --- | --- |
| 0:00-0:07 | Demo hero. Sealed letter, crimson seal, slow push in. | "This is Still Valid, the agent that prepares your family for the day you cannot answer." | Still Valid |
| 0:07-0:15 | Tap Prove presence. Seal presses in, proof appears. | "I check in to prove I am still here. The challenge is one time only, and replays are refused." | Presence proven |
| 0:15-0:27 | Silence Ladder. Three tiers, large numerals, cooling-off windows. | "If I go silent, it escalates in stages: three days, seven days, thirty days. Every tier waits through cooling-off first." | 3 / 7 / 30 days |
| 0:27-0:38 | Rehearsal. Day 1, Day 3, Day 7, Day 30 in rhythm. Synthetic label visible throughout. | "This rehearsal runs the real state machine on a synthetic clock. Nothing here is sent, and every person is synthetic." | Rehearsal. Synthetic. |
| 0:38-0:50 | Peak. Owner returns on day 3.5, cooling-off still running, one check-in cancels, packet stays sealed. Hold two beats. | "But if I answer on day three and a half, during cooling-off, one check-in cancels the pending release. The packet never opens." | Day 3.5. Cancelled. |
| 0:50-1:02 | Proof architecture card: demo, gateway, private worker, Box. Links to gateway and evidence visible. | "Three Sprites hold the boundary. The demo and recipient gateway have no Box access and no key. Only the private worker can decide." | Three Sprites and Box |
| 1:02-1:14 | Real recipient gateway, no Fly login. Premature attempt refused, wrong code refused, correct released tier opens. Code field masked. | "At the real gateway, too early is refused. A wrong code is refused. The right code opens the released packet from Box." | Refused. Refused. Open. |
| 1:14-1:23 | Evidence page. Verify hashes in browser, manifest root, anchor match, release identifier. Box folder shows ciphertext only. | "Box stores ChaCha20-Poly1305 encrypted packet payloads alongside the hash-chained manifest. The evidence page verifies the hashes, anchor, and release attestation in public." | Verify it yourself |
| 1:23-1:30 | Back to the seal. End card with demo URL. Hold. | "Still Valid. For the day you cannot answer." | still-valid-demo-camjo.sprites.app |

### Evidence that must be captured before recording

1. Demo Proof showing Three Sprites and Box, with gateway, evidence, and
   Box links, and the synthetic rehearsal separated from real retrieval.
2. Gateway without Fly login: premature 403, wrong code 403, cross-tier
   403, correct released tier 200, code masked in every frame.
3. Evidence page hash verification result, manifest root, anchor match,
   release identifier, and Box ciphertext objects with sizes and hashes.
4. Box shared folder showing ciphertext and manifest only, no plaintext,
   no key, no recipient code, no personal data.
5. Test and verifier output for the frozen release only: 42 tests,
   300 held-out scenarios, 0 false releases, verifier ALL PASS.
6. Frame QA: subtitles match narration word for word, no masked code is
   readable, no stale test count or two-Sprite wording appears anywhere.

### Claims forbidden in video, post, and submission

- No claim of a guaranteed win, podium, or score. ChatGPT's 91 is an
  outside assessment, not a Fly.io judging result.
- No adopter, real family onboarding, or production-readiness claim. The
  outside evidence is operator proof by maskur ramadhan, not adoption.
- No claim that the public demo retrieves from Box. The demo rehearses
  with synthetic packets; real retrieval happens through the gateway.
- No claim that Box holds plaintext, and no claim that the Box folder is
  a credential boundary. Box holds ciphertext, manifest, and proof.
- No end-to-end claim against a compromised private worker. The worker is
  the trust boundary and the threat model says so plainly.
- No claim that silence proves death, incapacity, or danger. Silence is
  only the trigger the owner configured.
- No real trusted person, real packet, phrase, key, token, or recipient
  code on any public surface.

## X post: exact text

Target time: 29 December 2026, 00:30 WIB, only on Andi's explicit word,
with the finished video attached to the main post. Show Andi the exact
text first.

Main post:

```text
Still Valid is my Fly.io Hack-mas agent: it acts when its owner goes silent. Check-ins prove presence; staged sealed packets in Box release only after cooling-off, and one check-in cancels a false alarm. Three Sprites, one private worker, public proof. @flydotio
```

Reply 1, links:

```text
Try it: https://still-valid-demo-camjo.sprites.app
Recipient gateway: https://still-valid-recipient-camjo.sprites.app
Evidence: https://still-valid-recipient-camjo.sprites.app/evidence
Code: https://github.com/andiPangeranm142/still-valid
```

Reply 2, proof and honest limit:

```text
Box stores ChaCha20-Poly1305 encrypted packet payloads alongside the hash-chained manifest: https://app.box.com/s/a5ux7b5is8s8ibm0plva16tdat3b4ygt
Every person and packet in this demo is synthetic. No real trusted person is contacted.
```

## Execution order

1. **Synchronize and freeze.** One release, one test count, one story
   across README, demo, gateway, evidence, Box, repo, tagged release,
   attestation, and this plan. Confirm the live surfaces fresh, not from
   a cached crawl, and fold in the independent security review result
   when it returns. Fix only proven errors; add no new feature.
2. **Record the evidence.** Capture the six mandatory evidence items
   above from the frozen release, codes masked, synthetic labels visible.
3. **Make the video once.** 90 seconds exactly as storyboarded, narration
   and subtitles locked, full frame, story, and voice QA before it is
   called finished. Video is a bonus under the official rules and does
   not replace the required post or submission.
4. **Post on Andi's word.** Attach the video, publish the exact main post
   tagging @flydotio at 29 December 2026 00:30 WIB if Andi confirms that
   time, then replies 1 and 2. Save the post URL immediately.
5. **Submit last, on Andi's word.** Verify the live form fields first,
   then fill the ready package below before the deadline,
   2 January 2027 14:59 WIB. After submitting, save the official
   confirmation and report every field exactly as sent.

## Submission package, ready to fill

- Agent name: Still Valid
- Code: https://github.com/andiPangeranm142/still-valid
- Demo: https://still-valid-demo-camjo.sprites.app
- Recipient gateway: https://still-valid-recipient-camjo.sprites.app
- Evidence: https://still-valid-recipient-camjo.sprites.app/evidence
- Connector used: Box
- Demo post: pending, fill with the live post URL after step 4
- Video: pending, fill only if the form asks and the video is finished
- Description:

```text
Still Valid is the agent that acts when its owner goes silent. Check in to prove you are still here. Go silent past your own thresholds and it releases encrypted sealed packets from Box to the people you trust, in stages, each after a cooling-off window one check-in cancels as a false alarm. Three Sprites hold the boundary: a public synthetic demo and a public recipient gateway with no Box access and no key, and one private worker that is the only Box connector recipient and the only release authority. Box stores ChaCha20-Poly1305 encrypted packet payloads alongside the hash-chained manifest. Anyone can verify the evidence, anchor, and release attestation in public. Every person and packet in the demo is synthetic.
```

- Deadline: 2 January 2027, 14:59 WIB
- Gate: no recording, posting, or submission without Andi's explicit word.

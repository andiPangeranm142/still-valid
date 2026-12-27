# Submit audit and public repo checklist (checked live 27 Dec 2026)

## Rules audit against https://fly.io/hackmas/ (fetched live 27 Dec 2026)
- Personal agent on a Sprite plus at least one Sprites connector: DONE.
  Two Sprites, Box connector on the private worker only.
- Built during Hack-mas, 26 Dec 2026 to 1 Jan 2027: DONE, pivot built 26 Dec.
- Share: post on X, Bluesky, LinkedIn, or Reddit with a short demo, tag
  @flydotio. Video earns bonus points, does not affect score. NOT DONE,
  draft ready in POST_DRAFT.md, waits for Andi's word.
- Submit form (Google Docs link on the official page): link to code, link
  to demo, a sentence or two about the agent, before midnight PST 1 Jan
  2027, which is 2 Jan 2027 14:59 WIB. NOT DONE, waits for Andi's word.
- Note: the live page now says multiple projects are allowed. Still Valid
  is our single entry regardless.
- Prizes announced by email 4 to 7 Jan 2027. No live presentation.

Exact submit fields still missing: public code link, demo post link.
Ready now: demo link, description in SUBMISSION_DRAFT.md.

## Public repo checklist (do not create or push without Andi's word)
Include: README.md, ARCHITECTURE.md, DESIGN.md, app.py, core.py,
box_client.py, tick.py, static/, tests/, deploy.sh, docs/DEMO_SCRIPT.md,
docs/VIDEO_STORYBOARD.md, docs/qa/ screenshots.
Exclude: __pycache__/, *.db, .env, any phrase or phrase hash value,
Sprite tokens, Box credentials, hidden_files/, GOAL.md, POST_DRAFT.md and
SUBMISSION_DRAFT.md until posted and submitted.
Secret scan 27 Dec 2026: clean. Only hits are the env var name
STILL_VALID_PHRASE_SHA256, the word token in comments, and a test fixture
phrase inside tests. No real secret, phrase, or token in the codebase.
README final: mechanism, two-Sprite boundary, run instructions, proof,
honest limits. Test count updated to 17, em dashes removed.
Git author must stay Andi Pangeran. Check git log after first push.

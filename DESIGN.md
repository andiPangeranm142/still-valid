# Still Valid design direction

Chosen 26 December 2026 after the night-watch UI was rejected as generic.

Three proposals considered:
1. Porcelain letter (chosen): a sealed letter resting on a quiet porcelain
   surface. Editorial serif, hairline rules, one seal-red accent, generous
   whitespace. Calm, presence, trust.
2. Clinical heartbeat instrument: monitor traces and vital-sign numerals.
   Rejected, it reads as medical anxiety, the opposite of the product.
3. Quiet architecture: arch frames and stone. Rejected, too close to recent
   personal page work.

The design dataset query returned a dark trust-blue liquid-glass system.
Rejected as the generic pattern this redesign exists to escape. Its minimal
single-column, large-type, whitespace guidance was kept.

## Tokens
- Porcelain paper #f6f4ee, raised letter #fffdf8, ink #191a17,
  soft ink #55534b, hairline #ddd8ca, seal red #b3382a (the only accent),
  deep green #2e5b4f reserved for proven/success states.
- Newsreader for display and state words, Instrument Sans for interface
  text, system monospace only for hashes and measured data.
- Spacing scale 4/8/16/24/32/48/72. Radii 14 to 18 on letter surfaces,
  pills only on small controls.
- Shadows carry offset and soft blur. Borders are hairlines for structure.

## Motion
Premium archetype: 350 to 600ms, cubic-bezier(0.4, 0, 0.2, 1), no overshoot.
One signature moment: the seal presses in when presence is proven. A slow
pulse line breathes as ambient layer. Reduced motion disables both.

## Rules
No dark panel template, no card grid, no gradient text, no glass, no
progress ring standing in for content, no emoji icons, no em dash in copy.
Desktop is a full composition, not a widened phone column.

## Atmosphere and menu (27 December 2026)
Flat porcelain rejected by Andi as plain. The background is now a layered
scene, every layer tied to the subject: laid-paper chain lines and fiber
grain (the sheet), a warm window-light shaft crossed by mullion shadows
(the room), a giant faint seal watermark (the seal remembered by the
paper), pulse contours with one heartbeat trace low in the frame
(presence), a calendar time ruler in the desktop margin (the waiting),
alternating warm section washes, and a soft vignette. Scroll parallax is
feather-light via CSS scroll-driven animation where supported. All
CSS/SVG, no image assets, contrast untouched, reduced motion honored.

Navigation: home stays short (hero, seal, check-in). Silence Ladder,
Rehearsal, Proof, and Audit are separate hash-routed views behind a real
menu, a premium paper sheet with numbered serif entries on mobile and
quiet top navigation on desktop, active state always visible.

## Visual excellence pass (27 December 2026)
Andi ordered every surface raised until it looks truly beautiful:
background, menu backdrop, and all the rest. Same porcelain-letter
world, deeper physics everywhere. Background gained a second light
shaft, drifting dust motes, a faint vertical "quiet" watermark, and
stronger grain and vignette. The letter tilts on the desk with ruled
lines, an inner hairline frame, paper grain, and a flap that casts a
shadow. The wax seal is an irregular pour with an embossed ring, a
drip, and light on its shoulder; it presses deeper on proven check-in
and leans toward a desktop pointer. Header is a letterhead with a
physical brand seal, animated nav underlines, and a pulsing mode dot.
Presence facts are a dotted-leader ledger; check-in lives on its own
sheet with a sheen-sweep seal-red button. Ladder tiers sit on a red
rail with stamped badges. Rehearsal day tabs are calendar tabs on a
ruled sheet; the timeline is a rail with seal nodes. Proof columns
carry wax dots and hash chips. Audit rows are ledger entries with hash
chips. The mobile menu is a sheet of paper lifted off the desk: warm
blurred backdrop, light shaft, ruled lines, grain, giant SV watermark,
numbered serif entries with active rail and arrow, wax seal in the
foot. View transitions turn like pages of one letter. QA: Playwright
mobile 390 and desktop 1440, every view plus menu and check-in success,
overflow 0 after a mode-badge specificity fix, tests 14/14.
Glass was permitted by Andi on 27 December 2026 and is used only where
it lifts the scene: letterhead header, mode badge, menu button,
synthetic stamp, menu backdrop, the menu sheet leading edge, hash
chips, active day tab, and badges. Blur plus saturation, light
borders, offset shadows, solid fallback without backdrop-filter.
Paper remains dominant; contrast unchanged.

## Cool porcelain palette (27 December 2026)
Warm cream porcelain rejected by Andi ("warna nya itu loh"): the yellowed
paper read dull and light-brown, not premium. Palette replaced wholesale,
not tweaked. Cool porcelain #f2f5f8 base, pure white letter #ffffff,
blue-black ink #101826, slate soft ink #4c5d6e, hairline #d8e0e9, one
elegant burgundy seal accent #a11f35 (deep #7e1d2e), cool teal proven
#12705f. Every shadow, light shaft, glass tint, grain, and wash moved
from warm amber/brown to neutral cool blue-gray; the gold-brown accent
became slate #5b6b7d. Sealed-letter identity unchanged; the color is now
clean, cool, and expensive. QA mobile hero/menu + desktop reshot,
overflow 0, tests 14/14.

## The Vigil (28 December 2026)
Andi rejected the 3D porcelain pass as "gitu-gitu doang": the change was
too subtle to feel. Total inversion, not a tweak. A cinematic dark stage
(#05070b) where one glowing ivory sealed letter is the only light source
in the room. Bone Newsreader at monumental scale, the words "you cannot
answer" in glowing crimson italic, a 128px crimson wax seal with drip and
halo, three dark packet layers behind the letter (Day 3, 7, 30), and the
waiting drawn as a rail of light from teal through amber to crimson.
Background is layered: warm radial glow, crimson counter-glow, giant
outlined SV, a traveling heartbeat trace, calendar ruler, vertical
"quiet", drifting dust, grain, vignette. The bottom dock is the only page navigation, five numbered pages,
active state crimson with glow. No hamburger menu, no top nav row
(Andi, 28 Dec 2026: one navigation is enough). On mobile
the glowing letter sits inside the first screen, under the headline.
Skills applied for real: product_interface_design (one focal point, two
typefaces, one accent system), frontend_design_direction (memorable
detail, anti generic dark navy and card grid), motion_design Premium
archetype (350 to 600ms, cubic-bezier(0.4,0,0.2,1), three motion layers,
staggered entrance), design-reference-workflow (direction not imitation,
differs from SIGHTLINE reticle theatre and FEARLESS violet arena on
motif and palette). Copy trimmed hard the same night: no filler
sentences, claims and honest limits kept exact. QA headless Chromium
mobile 390 and desktop 1440, every view, before/after side by side in
docs/qa/before-after-vigil.jpg. Tests 24/24, demo live HTTP 200 with the
new CSS verified by curl, worker private 302. Static files pushed to
both Sprites without recreating services, so worker env stayed intact.

Frozen release test count (28 Dec 2026): the QA counts above are
dated snapshots. The frozen release sv-e607046 runs 42 tests.

---
version: 1
slug: "src-rim-sentinel-console-static-index-html"
primary_target: "src/rim_sentinel/console/static/index.html"
related_targets: []
---

# Surface: rim-sentinel console (live feed)

Mode: Operate. A local, read-only page one maintainer keeps open in a full window for sit-down reviews of Workshop mod versions; screenshots of it get shared with outsiders, mostly RimWorld players and modders.

Job: see which versions gained something worth a look (alerts first), read why, open the Workshop page. No dismiss or acknowledge (decided 2026-12-10).

## Direction contract

THESIS: The feed reads like the colony's own letters. A RimWorld player knows from colour alone what a red, yellow or blue letter means; the console uses that grammar for mod versions instead of the category's severity-badge table.

OWN-WORLD: The game's window language: near-black window fill (21,25,29) with the slate border (97,108,122), section grey (42,43,44), option text blue (204,217,255), the selected-option brown (82,71,54) for the open row. Levels take the letter colours: alert = ThreatBig (204,115,115), gained = NegativeEvent (204,196,135), first seen = PositiveEvent (120,176,216), quiet = NeutralEvent (175,176,185). Square corners, 1px borders, no shadows except the open window. Colours only: no Ludeon textures, icons, fonts or art. Light theme is the same grammar on a paper-grey ground, letter colours deepened for contrast.

STORY: The maintainer sees at a glance how many letters arrived and which are red, reads a row's findings without opening it, and opens one as a game window to see the whole record; an outsider seeing a screenshot reads it as "RimWorld told me this mod gained process calls".

FIRST VIEWPORT: Header bar (wordmark, live state, totals, theme switch); tab row with counts and search on the right; feed column of rows (time, level word in letter colour, title + packageId + facts, finding chips, Details) with day headers; a right rail 300px wide: Alerts readout at top (one line per alert class, red/yellow fills like the game's alert list), the letter stack anchored to its bottom (newest red/yellow/blue letters, click to jump to the row).

Signature interaction: the letter stack. New alerts and gains arrive as letters at the rail's foot; clicking one scrolls the feed to its row and opens its details as a game-style window with the feed dimmed behind it.

FORM: user-steered direction off the roll (RimWorld's own UI, raised by the principal after the hand); not on the ordered list. seed:cba50170cc4fc3be

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

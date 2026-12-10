---
name: rim-sentinel console
description: A live feed of Workshop mod versions, read in RimWorld's own letter and window colours.
colors:
  ground: "#0c0f12"
  win: "#15191d"
  win-line: "#616c7a"
  section: "#2a2b2c"
  section-line: "#42464b"
  rule: "#23282e"
  text: "#e2e2e2"
  muted: "#a6acb3"
  faint: "#8a9199"
  option: "#ccd9ff"
  option-hover: "#ffec6e"
  selected: "#524736"
  selected-line: "#8a7653"
  name: "#d09b61"
  alert: "#cc7373"
  gain: "#ccc487"
  first: "#78b0d8"
  neutral: "#afb0b9"
  ok: "#9fd38a"
  alert-fill: "#36292c"
  gain-fill: "#2d2f2b"
  ground-light: "#e4e2dd"
  win-light: "#f7f6f3"
  win-line-light: "#8d949c"
  section-light: "#ebe8e2"
  section-line-light: "#c3bdb2"
  rule-light: "#e0dcd4"
  text-light: "#1d2024"
  muted-light: "#4f555c"
  faint-light: "#62686f"
  option-light: "#27449a"
  option-hover-light: "#7a5a00"
  selected-light: "#ead9b6"
  selected-line-light: "#a8925f"
  name-light: "#8a531c"
  alert-light: "#a33a37"
  gain-light: "#6f5d08"
  first-light: "#2a6591"
  neutral-light: "#5a5e66"
  ok-light: "#3b7a2c"
  alert-fill-light: "#e8d4d1"
  gain-fill-light: "#e5e2d4"
typography:
  wordmark:
    fontFamily: "\"RimWord\", \"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 400
    letterSpacing: "0.02em"
  headline:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 600
  title:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 600
    lineHeight: 1.45
  body:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  body-small:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.45
  section-label:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 600
  level:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "11.5px"
    fontWeight: 700
    letterSpacing: "0.04em"
  chip-tag:
    fontFamily: "\"Segoe UI\", -apple-system, BlinkMacSystemFont, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 700
    letterSpacing: "0.03em"
  mono:
    fontFamily: "ui-monospace, \"SF Mono\", SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.92em"
rounded:
  none: "0px"
  dot: "50%"
spacing:
  tab-gap: "3px"
  chip-gap: "4px"
  row-y: "10px"
  row-x: "14px"
  rail-gap: "16px"
  gutter: "20px"
components:
  button:
    backgroundColor: "{colors.section}"
    textColor: "{colors.option}"
    typography: "{typography.body-small}"
    rounded: "{rounded.none}"
    padding: "3px 11px"
  button-hover:
    textColor: "{colors.option-hover}"
  tab:
    backgroundColor: "{colors.section}"
    textColor: "{colors.option}"
    rounded: "{rounded.none}"
    padding: "5px 12px 6px"
  tab-hover:
    textColor: "{colors.option-hover}"
  tab-selected:
    backgroundColor: "{colors.win}"
    textColor: "{colors.text}"
    padding: "5px 12px 7px"
  search:
    backgroundColor: "{colors.win}"
    textColor: "{colors.text}"
    rounded: "{rounded.none}"
    padding: "5px 9px"
  row:
    backgroundColor: "{colors.win}"
    textColor: "{colors.text}"
    typography: "{typography.body}"
    padding: "10px 14px"
  row-alert:
    backgroundColor: "{colors.alert-fill}"
  row-gain:
    backgroundColor: "{colors.gain-fill}"
  row-selected:
    backgroundColor: "{colors.selected}"
  chip:
    textColor: "{colors.text}"
    typography: "{typography.body-small}"
    rounded: "{rounded.none}"
    padding: "1px 7px"
  alert-line:
    textColor: "{colors.text}"
    rounded: "{rounded.none}"
    padding: "5px 9px"
  letter:
    backgroundColor: "{colors.win}"
    textColor: "{colors.text}"
    typography: "{typography.body-small}"
    rounded: "{rounded.none}"
    padding: "6px 10px"
  letter-hover:
    textColor: "{colors.option-hover}"
  window:
    backgroundColor: "{colors.win}"
    textColor: "{colors.text}"
    rounded: "{rounded.none}"
    width: "min(700px, 92vw)"
  jump:
    backgroundColor: "{colors.first}"
    textColor: "{colors.win}"
    rounded: "{rounded.none}"
    padding: "5px 14px"
---

# Design System: rim-sentinel console

## Overview

**Creative North Star: "The Colony's Own Letters"**

The console borrows RimWorld's interface language instead of a monitoring dashboard's. Every
scanned mod version is a letter, and its level is told the way the game tells it: a red letter
is a threat, a yellow one is a setback, a blue one is good news, a grey one is nothing much. A
RimWorld player reads a row's urgency from colour before reading a word, and a screenshot
passed to someone outside the project still reads as the game reporting on a mod.

The world is the game's windows: a near-black window fill framed by a 1px slate border,
section bands in flat grey, clickable text in the pale option blue that turns yellow under the
pointer, and the brown the game uses for a selected option. It is dense and flat. Rows are
compact, corners are square, and nothing lifts off the page except the details window, which
opens over a dimmed feed the way a game dialog does. The light theme keeps the same grammar on
a paper-grey ground with every letter colour deepened for contrast.

Provenance: the dark theme's colour values are taken from RimWorld's own UI and letter
definitions (window fill 21,25,29; border 97,108,122; section grey 42,43,44; option text
204,217,255; selected option 82,71,54; letter colours ThreatBig 204,115,115, NegativeEvent
204,196,135, PositiveEvent 120,176,216, NeutralEvent 175,176,185; name colour #d09b61). Only
colours are borrowed. No Ludeon texture, icon, font or art ships in the console; the envelope
is drawn here as inline SVG.

**Key Characteristics:**
- Level is carried by the four letter colours, on a word, an envelope and (for alert and gain) a row tint.
- Square corners and 1px borders throughout; the only round shape is the live-state dot.
- Option-blue interactive text that turns yellow on hover, as the game's menus do.
- Flat surfaces; one shadow, on the details window.
- Two themes from one set of `light-dark()` custom properties: auto follows the system, the header switch pins one.

## Colors

A dark slate window palette with four letter colours as the only saturated hues, each tied to one meaning.

Every colour is one `light-dark(light, dark)` custom property in `app.css`; the frontmatter
records the dark value under the plain key and the light value under `-light`. The root's
`color-scheme` picks one; `data-theme` on the root pins light or dark.

### Primary
- **Threat Red** (`--alert`): the alert level. Level word, envelope, tab count on the Alerts tab, alert chips' tag and border, and the Alerts readout lines. Its 18% mix into the window fill (`alert-fill`) tints alert rows and the error banner.

### Secondary
- **Setback Yellow** (`--gain`): the "gained" level, a version that gained a capability below alert. Level word, envelope, gain chips, "Gained:" readout lines, the warning state in the header. Its 13% mix (`gain-fill`) tints gained rows.

### Tertiary
- **Good-News Blue** (`--first`): new and first-seen versions. The level word on rows and in the window head, the seen word under an alert or gained level, and a new row's envelope (a first-seen row's envelope drops to faint, so a new mod reads first); the page's `accent-color`, and the fill of the jump button.

### Neutral
- **Window Fill** (`--win`): the feed window, header, rows at rest, letters and the details window.
- **Ground** (`--ground`): the page behind the windows, also the sticky tab bar's backing.
- **Slate Border** (`--win-line`): every window frame, the selected tab, buttons, the search field.
- **Section Grey** (`--section`) and **Section Line** (`--section-line`): day headers, unselected tabs, button faces, chip borders.
- **Rule** (`--rule`): hairlines between rows and inside the window.
- **Text / Muted / Faint** (`--text`, `--muted`, `--faint`): titles; meta lines and section labels; dates, counts and quiet-row level words.
- **Option Blue** (`--option`): resting colour of every clickable text control.
- **Menu Yellow** (`--option-hover`): hover colour of every clickable text control, and the focus outline.
- **Selected Brown** (`--selected`, `--selected-line`): the open row, the pressed theme button, text selection.
- **Name Gold** (`--name`): the mod author's name in a row's meta line, as the game colours names.
- **Quiet Grey** (`--neutral`): the default `--tone` for rows and window heads with no stronger level.
- **Live Green** (`--ok`): the header's live-state dot only. Not a game letter colour.

### Named Rules
**The Letter Colour Rule.** Each letter colour keeps one meaning: red is a threat (alert rows, a failed poll), yellow a setback (gained rows, a stale scan), blue news (new and first-seen rows, unseen rows waiting), grey nothing much. None is used for decoration, branding or emphasis.

**The Colours-Only Rule.** Values may come from the game's UI and letter definitions; textures, icons, fonts and art may not.

**The Option Text Rule.** Clickable text is option blue at rest and menu yellow under the pointer. A pressed or selected control turns to plain text colour on the selected brown.

## Typography

**Body Font:** the system UI sans ("Segoe UI", then the Apple and generic system faces)
**Label/Mono Font:** the system monospace (`ui-monospace`, SF Mono, Menlo, Consolas)

**Character:** One utilitarian sans at small sizes, as a game's information panels are, with monospace reserved for identifiers that come from mod files (packageIds, class names, file names).

### Hierarchy
- **Wordmark** (RimWordFont, 400, 20px, 0.02em): "Rim Sentinel" in the header, in a fan-made font in the style of the game's logo, served by the console itself; the only element above body size outside the window.
- **Headline** (600, 17px): the details window's title.
- **Title** (600, 14px/1.45): a row's mod title. First-seen titles drop to 500; quiet titles to 500 in muted.
- **Body** (400, 14px/1.45): base text and the window's summary sentence, held to 65ch.
- **Body small** (400, 12.5px): meta lines, buttons, letters, fact lists, times.
- **Section label** (600, 12 to 13px, muted): rail headings, window sub-headings, day headers (12px, 0.02em).
- **Level** (700, 11.5px, 0.04em, uppercase): the level word in the letter colour.
- **Chip tag** (700, 11px, 0.03em, uppercase): the event name at the head of a finding chip.
- **Mono** (0.92em): packageIds, capability details, assembly names.

Counts and times use `tabular-nums`.

### Named Rules
**The Word Not Badge Rule.** A level is a coloured uppercase word in its own column, never a filled pill or badge.

## Layout

A full-window, two-column page: the feed column (`minmax(0, 1fr)`) and a 300px rail, 20px
apart, inside a 1440px container with 20px gutters. Three layers stick as the feed scrolls: the
header, the tab bar under it, and each day header under that (their offsets come from
`--header-h` and `--bar-h`, set by script).

A feed row is a five-column grid: envelope (16px), time (48px), level word (88px), the main
block, and the Details button. Rows pad 10px by 14px and separate by a 1px rule. Tabs stand on
the feed window's top edge with 3px between them; the selected tab drops 1px to merge with the
window.

The rail stretches to the viewport: the Alerts readout at its top, the letter stack pushed to
its foot, newest letter at the bottom.

Breakpoints: at 1080px the rail moves above the feed, the readout wraps into a row of lines and
the letter stack is hidden. At 720px gutters shrink to 10px, the tabs scroll sideways above a
full-width search, and a row reflows into two lines (envelope, time, level and button; then the
main block).

## Elevation & Depth

Flat. Depth comes from tone: the ground sits darkest, windows one step lighter, section bands
lighter again, and alert or gain rows carry a tint of their letter colour. Borders, not
shadows, separate surfaces.

### Shadow Vocabulary
- **Game window** (`box-shadow: 0 18px 50px rgb(0 0 0 / 0.45)`): the details window only, over a `rgb(6 8 10 / 0.55)` backdrop.
- **Arrival tint** (`inset 0 0 0 999px` of the row's tone at 22%, fading over 4s): a row that arrived since the last poll. Not elevation; a temporary fill drawn with an inset shadow.

### Named Rules
**The One Window Rule.** Only the details window casts a shadow, and the feed dims behind it. Nothing else lifts.

## Shapes

Square everywhere: zero radius on windows, tabs, buttons, chips, fields, letters and readout
lines, with 1px borders throughout. The single circle is the 8px live-state dot in the header.
The envelope (16 by 12 in rows, 26 by 18 in letters) is a stroked rectangle with a V flap,
filled at 20% of its stroke colour.

## Components

### Buttons
Flat game buttons whose label does the talking.
- **Shape:** square (0px), 1px slate border.
- **Default:** section-grey face, option-blue label, 12.5px, 3px by 11px.
- **Hover:** label turns menu yellow, face lightens by a 6% text mix.
- **Focus:** 2px menu-yellow outline, 2px offset (global).
- **Jump to new rows:** the one filled control, a good-news-blue face with window-colour text, fixed at the top centre of the feed while new rows wait.
- **Window close:** a 28px transparent square with a drawn cross in option blue; hover shows the slate border and yellow cross.

### Tabs
Game tabs standing on the feed window's top edge.
- **Default:** section-grey face, section-line border without a bottom edge, option-blue label with a faint count.
- **Selected:** window fill, slate border, text colour at 600, 1px taller so it merges into the window.
- **Alerts tab:** its count is threat red at 700.

### Theme switch
A bordered segmented group of three text buttons (Auto, Light, Dark) in option blue; the pressed one is text colour on selected brown.

### Search field
Window fill, slate border, square, 13px; faint placeholder.

### Feed rows (signature)
- **Envelope:** drawn in the row's tone; first-seen and quiet rows draw it faint, so only alert, gain and new envelopes carry colour.
- **Level word:** the tone colour, uppercase; faint for "No gain" and "Code unchanged". A mod's first version with an alert or a gain adds its seen state on a second line, "New" or "First seen", in good-news blue; without one, that word is the level word.
- **Main block:** title linked to the Workshop page (hover: yellow, underlined), packageId in muted mono, then a meta line where the author's name is in name gold.
- **Tints:** alert rows on `alert-fill`, gain rows on `gain-fill`; others on the window fill with a 4% hover lift.
- **Open row:** selected brown, with muted and faint text lightened to stay readable on it.
- **Arrival:** an arriving row fades from a 22% tone tint over 4s; with reduced motion it gets a 1px tone outline instead.

### Finding chips
Square chips on a 5% text tint with a section-line border: an uppercase tag, a lower-case capability class in muted, and the detail in mono. Alert chips take a red tag and a half-red border, gain chips the yellow equivalents. A dropped capability is struck through.

### Alert readout
One full-width line per alert class: label left, bold count right. Alert lines sit on a 20% threat-red fill with a half-red border; gain lines on a 16% yellow fill. Hover turns the text yellow. Clicking one filters the feed to that class.

### Letter stack (signature)
The newest alerts and gains as letters at the rail's foot, newest last: window fill, slate border, a 26 by 18 envelope in the letter colour, then "Alert: title" or "Gained: title" truncated to one line. Hover turns text and border yellow. A new letter slides in from the screen's right edge over 0.9s (none with reduced motion). Clicking one brings its row into view and opens its window.

### Details window
A native dialog, at most 700px wide and 86vh tall, framed as a game window: window fill, slate border, the one shadow. Head: 17px title, the level word in its tone, the packageId. Body: a one-sentence summary at 65ch, the meta line, the gained findings as a column of chips, and a two-column fact list. Foot: right-aligned buttons (Open on Workshop, Jump to row, Close).

### Header
A sticky window-fill bar with a slate bottom border: wordmark, live state (dot plus muted text; yellow and red tones for warning and failure), tabular totals, the theme switch. A red-tinted banner under it reports a failed poll.

## Do's and Don'ts

### Do:
- **Do** take every colour from the `light-dark()` custom properties in `app.css`, so both themes stay in step.
- **Do** give a new level or event its colour from the four letter colours by meaning: threat red for alert, setback yellow for gained, good-news blue for new and first seen, quiet grey otherwise.
- **Do** keep corners square and borders at 1px, with the slate border on window frames and section line inside them.
- **Do** make clickable text option blue at rest and menu yellow on hover, with the 2px yellow focus outline.
- **Do** keep quiet rows quiet: faint level word, faint envelope, muted 500-weight title, no tint.
- **Do** use monospace only for text that comes from mod files or the scanner's keys.

### Don't:
- **Don't** use a letter colour outside its meaning, including for branding or emphasis.
- **Don't** ship Ludeon textures, icons, fonts or art; colour values are the only thing borrowed.
- **Don't** round corners or put levels in filled pills or badges.
- **Don't** add shadows outside the details window.
- **Don't** tint new, first-seen or quiet rows; only alert and gain rows get a fill.

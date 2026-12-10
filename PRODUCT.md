# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

The maintainer who runs rim-sentinel. They open the console for sit-down reviews, full
window, to go through what the scanner found since they last looked. They share screenshots
of it with people outside the project (a community manager, other modders), so a captured
row has to read clearly to someone who has never seen rim-sentinel.

## Product Purpose

rim-sentinel watches RimWorld's Steam Workshop for mod updates that gain dangerous
capabilities: an update that starts calling processes, opening network connections, shipping
native binaries or a bundled interpreter. The console is its live feed: every version the
scanner checked, newest first, with what it gained over the item's previous version. Success
is that an alert is never missed and can be understood, and shown to someone else, at a
glance.

## Positioning

The signal is a change, not a finding. Honest mods use the network and native code, so the
console leads with what a version gained over the last one, worked out with the scanner's own
comparison, rather than with everything a mod can do.

## Operating Context

- A local server (`python -m rim_sentinel.console`) reads the `mods` schema in Supabase with
  the secret key, or the scanner's own state file read-only where no Supabase is set up, and
  serves the page on 127.0.0.1. It reads every 30 seconds; the scanner runs every 5 minutes
  after its last run ends.
- Volume: around 500 updated items a day. In the first weeks most rows are items seen for the
  first time, which count only their alerts.
- Escalation of a real finding happens outside the console, by the maintainer.

## Capabilities and Constraints

- Read-only by decision (2026-12-10): no dismiss, acknowledge or triage state. The console
  shows what the scanner found and nothing else.
- Supabase holds versions and capability keys only; the scanner's own alerts and events stay
  on the machine it runs on. Alerts shown here are derived from capability keys, so alerts the
  scanner raises from other checks (bundled-runtime comparisons) do not appear.
- Mod titles, About.xml fields and file names are written by mod authors, the untrusted party:
  always rendered as text, never as markup. The page runs under a strict CSP (no inline
  script or style).
- Row levels: alert, gained, no gain, code unchanged. A mod's first version also carries a seen
  state, shown under an alert or gained level and on its own otherwise: new (Steam published the
  mod at most 7 days before the version) or first seen (an older mod met for the first time).
  Capability tiers: alert, review, note.
- A per-version size (`file_size`) is being added to the schema; show it when present.

## Evidence on Hand

Live data only: the `mods` schema in Supabase. No sample screenshots, logos or brand assets
exist; none are to be invented.

## Product Principles

- Alerts first: nothing on the page may compete with an alert for attention.
- A row must make sense out of context, in a screenshot, without the rest of the page.
- Say what the scan found, not what it suspects: describe behaviour, never guess intent.
- Quiet rows stay quiet; volume must never bury signal.

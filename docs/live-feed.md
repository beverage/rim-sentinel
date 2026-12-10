# The live feed

The page in full: what each tab means, the window of time it shows, where it reads from and its
options. The [README](../README.md#the-live-feed) has the summary.

```bash
PYTHONPATH=src python3 -m rim_sentinel.console
```

serves a page at `http://127.0.0.1:5310/` listing each version rim-sentinel has finished, newest
first: what it gained over the item's previous version (worked out with the scanner's own
comparison, so a row says what the scan said), and its capabilities, assemblies and About.xml
fields on request. Filters pick out alerts, gains, new mods, first-seen items and versions with
nothing new. New and First seen are a state a mod's first version carries beside its level: New
when Steam published the mod at most 7 days before that upload, First seen when the mod is older
and rim-sentinel is meeting it for the first time, usually through an update. A first version
with an alert or a gain reads, for example, Alert and New, and is listed under both tabs. The
server listens on loopback only and answers only requests addressed to localhost.

The page shows one window of time: the last hour, 24 hours (the default), 7 days, 30 days, all
time, or a range picked with Custom. The arrows step a window back and forward, and a window that
ends now takes new versions as they arrive. Times are scan times, when rim-sentinel finished a
version. The address bar keeps the window, the tab and the search, so a link opens the same view.

The counts on the tabs cover the whole window, not only the rows loaded, and a search narrows
them. Above the list, a bar for each stretch of the window (five minutes for an hour, an hour for
a day, six hours for a week, a day for a month) stacks the open tab's versions by level, and the
totals under the bars are that tab's too. Click a bar, or drag across several, to zoom to them.
The list loads 50 rows at a time as it scrolls.

It reads one of two sources, every 30 seconds (`--interval`):

- **Supabase**, when `SUPABASE_URL` and `SUPABASE_SECRET_KEY` are set, from the settings file or
  the file `--env` or `SUPABASE_ENV` names. The secret key stays in the server.
- **The state file**, `state.sqlite` in `RIM_SENTINEL_DATA`, when no Supabase setting is given at
  all, or with `--local`. A Supabase setting given without the rest stops the feed instead. The
  file is opened read-only for each read, so the scanner goes on writing it meanwhile; run the
  feed on the machine that runs the scans.

The state file is read as the rows `sync` would send, so for a version both sources hold, the
page shows the same row. Supabase can also hold versions sent from another machine, and the state
file can be ahead on titles and publication times until the next run sends them.

At start the server loads the last 24 hours. When a page asks for a window that reaches further
back, it reads older history a day at a time between reads of new versions, and the page says how
far back it has counted meanwhile. What it has loaded stays in memory until the server stops.

The repost check behind a new item's first version compares only with the items its source
holds. `--port` and `--preload` (the history loaded at start: `24h` by default, or a span such
as `90m` or `7d`, or `all`) change the rest.

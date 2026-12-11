# Supabase

Every table rim-sentinel keeps in Supabase. The
[README](../README.md#keeping-a-record-in-supabase) has the summary and the setup.

## The mods schema

rim-sentinel can keep a record of every item and version it reads in Supabase, which also gives
a mod database built from what each upload says about itself. `sql/mods-schema.sql` creates:

- `mods.items`: one row per Workshop item, with its title, creator's Steam id, dates, newest
  version, and the links its own text gives (`source_links`, `channel_links`; below);
- `mods.versions`: one row per upload, with its About.xml fields, file counts, size in bytes
  (`file_size`, as Steam's listing gave it when the version was queued), a digest of its code
  files, its capability keys and the namespaces its assemblies define types in, and when its
  scan reached the table (`synced_at`, set by a trigger on insert and on a new scan). The live
  feed reads new rows by `synced_at`, so a version sent long after its scan still reaches it;
  without the column it reads by scan time;
- `mods.packages`: a view listing every item that declares each packageId. Continuations and
  re-uploads share packageIds, so one packageId can have several items.

Only what a mod or Steam publishes goes there. Subscriber counts change constantly and are left
out; what rim-sentinel suspects goes to the `sentinel` schema below. Row-level security is on
with no policies, so only the secret key and project members can read it.

To set it up, run the file in the project's SQL editor, then add `mods` to the Data API's
exposed schemas and save. Until both are done, runs log why and keep every version for a later
send.

The file is safe to run again: on a project made from an older copy it adds the columns and the
trigger that copy lacked. `file_size` came after the first versions were sent; `rim-sentinel
sizes` fills it in for those, from local state, else from Steam's current record of the item,
which can size only the item's current version. `namespaces` came later still: versions sent
before it hold none until a rescan, and until it exists, runs and the live feed skip the repost
check against Supabase and say why. `source_links` and `channel_links` came after that: until
they exist, items are sent without their links and each run says which lines to run; once they
exist, every item with links is sent again.

### Links

An item's links come from its Steam description and its newest version's About.xml (the
description and `<url>`), the text a player reads before running the mod. Two kinds are kept,
named for what the link is rather than the site:

- `source_links`: a repository on a known code host (GitHub, GitLab, gitgud, Codeberg,
  Bitbucket, Gitee), cut to the repository root, or an owner's page there. It is a lead: nothing
  reads the repository to see that it holds this mod.
- `channel_links`: a Discord invite (in one spelling, `https://discord.gg/<code>`), a QQ group
  link, or a GitHub or GitLab Pages site, cut to the site's root.

Addresses inside `[img]` tags are pictures and are skipped; Steam's link filter is unwrapped.
Links to Discord messages, other Workshop items and raw file hosts are left out.

Items seen before links were kept hold none until read: each run reads the descriptions of up to
1,000 of them (one Steam Web API call per 100), and `rim-sentinel links` reads all of them at once.
Their About.xml is read again only on their next update, or by `rim-sentinel links --about`,
which costs two Steam logins per item. After a reboot of the host the previous version comes
from Supabase, which keeps no links per version, so an item's first update after it reads its
About.xml again even when the file is unchanged.

## The sentinel schema

What rim-sentinel suspects, and when it was watching, go to a second schema in the same project,
so they outlast a reboot of the machine that runs it. `sql/sentinel-schema.sql` creates:

- `sentinel.events`: one row per event (alert, gain, new host, new assembly, first code, repost,
  creator files, bundle), with its level, the rule set that raised it, its keys and one plain
  sentence on what it means (`summary`). Nothing in a row is read out of the mod's code beyond
  its file names and the web hosts it names, so these rows can be shown to anyone.
- `sentinel.evidence`: the findings behind each event, one row per hit: the member, the method
  it sits in, the strings beside it and the file. For a key at alert level that is every hit, up
  to 200; for any other key, the first 3. This is the part to keep private.
- `sentinel.runs`: one row per run, with the stretch of Steam's listing its poll read
  (`covered_from` to `covered_to`), how it ended, whether the self-test passed, what it queued
  and scanned, and the commit deployed.
- `sentinel.coverage_gaps`: a view of the stretches no run read.

Decisions about an alert (cleared, escalated, who was told) are not stored anywhere by
rim-sentinel. Events of one version and kind merge into one row per rule set, so a later bundle
check of the same version adds to its row; a rescan under new rules adds a row beside the old.

An event is sent after its version, which it refers to. To set it up, run the file after
`sql/mods-schema.sql`, then add `sentinel` to the Data API's exposed schemas and save. Until then
versions are still sent, and events and run records wait.

What happens after rim-sentinel stops watching for a while is in
[docs/operations.md](operations.md#downtime).

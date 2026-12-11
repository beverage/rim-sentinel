-- The mods schema: RimWorld Workshop items and their versions,
-- read from what each version uploaded. rim-sentinel writes it; apply this file once in the
-- project's SQL editor, then add `mods` to the exposed schemas (Project Settings, Data API).
--
-- Only facts a mod or Steam publishes, each with when it was read. No subscriber counts (they
-- change constantly) and nothing about modders beyond the creator's Steam id and name and the
-- author text.
-- What rim-sentinel suspects lives in the sentinel schema (sql/sentinel-schema.sql), not here:
-- mods holds only facts.

create schema if not exists mods;
grant usage on schema mods to service_role;

-- items: one row per Workshop item rim-sentinel has seen.
create table if not exists mods.items (
  workshop_id     bigint primary key,
  title           text not null,
  creator         text,                  -- the creator's Steam id, as Steam returns it
  created_at      timestamptz,           -- first published
  updated_at      timestamptz,           -- upload time of the newest version seen
  latest_hcontent text,                  -- that version
  first_seen      timestamptz not null default now(),
  checked_at      timestamptz not null default now(),
  source_links    text[] not null default '{}',
  channel_links   text[] not null default '{}'
);

-- source_links and channel_links: the links the item's own text gives, from its Steam description
-- and its newest version's About.xml (description and <url>). A source link is a repository root
-- (or an owner's page) on a code host; a channel link is a Discord invite, a QQ group or a GitHub
-- or GitLab Pages site's root. A source link is a lead: nothing has read the repository to see
-- that it holds this mod.

-- versions: one row per uploaded version, keyed by its depot manifest id (hcontent_file).
create table if not exists mods.versions (
  workshop_id        bigint not null references mods.items (workshop_id) on delete cascade,
  hcontent           text not null,      -- a uint64, so text
  uploaded_at        timestamptz,
  -- From the version's About/About.xml, as uploaded.
  package_id         text,               -- lower case: RimWorld compares packageIds without case
  package_id_raw     text,               -- as written
  name               text,
  author             text,               -- <author>, or <authors> joined with ", "
  supported_versions text[],
  dependencies       text[],             -- modDependencies packageIds, every game version, lower case
  load_after         text[],
  load_before        text[],
  url                text,
  about_sha1         text,               -- the About.xml file the fields came from
  about_parse        text,               -- ok | fallback | missing | too large
  -- From the version's file list and rim-sentinel's scan of its code.
  files              integer,            -- every file in the version
  file_size          bigint,             -- the version's size in bytes, as Steam's listing gave it
  code_files         integer,            -- files that can hold code (not art, sound, text, archives)
  code_digest        text,               -- sha256 over the code files' paths and SHA-1s
  capabilities       jsonb,              -- {"network|System.Net.Http.HttpClient": "review", ...}
  assemblies         text[],             -- .dll and .exe file names, lower case
  namespaces         text[],             -- namespaces its assemblies define types in, libraries' included
  scan               text,               -- scanned | carried (no code file changed since the last version)
  rules              text,               -- rim-sentinel's capability rules the keys follow
  scanned_at         timestamptz,
  synced_at          timestamptz not null default now(), -- when this scan reached this table
  primary key (workshop_id, hcontent)
);

-- A schema made before file_size, namespaces or synced_at existed gains them here. Rows already
-- there take their scan time as synced_at.
alter table mods.versions add column if not exists file_size bigint;
alter table mods.versions add column if not exists namespaces text[];
alter table mods.versions add column if not exists synced_at timestamptz;
update mods.versions set synced_at = coalesce(scanned_at, now()) where synced_at is null;
alter table mods.versions alter column synced_at set default now();
alter table mods.versions alter column synced_at set not null;

-- synced_at is set here, whatever the writer sends: on insert, and on an update that brings a
-- new scan (scanned_at changes). Other updates, a size filled in or a row sent again, keep it.
-- The live feed reads new rows by it, so a version that reaches this table long after its scan
-- (rim-sentinel offline, Supabase unreachable) still reaches the feed; scanned_at says when the
-- scan ran.
create or replace function mods.touch_synced_at() returns trigger
language plpgsql set search_path = '' as $$
begin
  if tg_op = 'INSERT' or new.scanned_at is distinct from old.scanned_at then
    new.synced_at := now();
  else
    new.synced_at := old.synced_at;
  end if;
  return new;
end $$;

drop trigger if exists versions_synced_at on mods.versions;
create trigger versions_synced_at before insert or update on mods.versions
  for each row execute function mods.touch_synced_at();

create index if not exists versions_package_id on mods.versions (package_id);
create index if not exists versions_newest on mods.versions (workshop_id, uploaded_at desc);
create index if not exists versions_namespaces on mods.versions using gin (namespaces);
create index if not exists versions_synced_at on mods.versions (synced_at);

-- creators: one row per Steam account that published an item rim-sentinel has seen, with the
-- name Steam shows for it. The name is how a continuation or a fork tells itself apart from the
-- mod it came from; About.xml's author text is whatever the uploader typed. Names change, so the
-- ones an account had before stay in previous_names (from when rim-sentinel first read it).
create table if not exists mods.creators (
  steamid        text primary key,        -- as mods.items.creator holds it
  name           text,                    -- Steam's display name when last read; null: Steam returned nothing
  profile_url    text,
  previous_names text[] not null default '{}',
  checked_at     timestamptz not null default now()
);

-- A schema made before the link columns existed gains them here.
alter table mods.items add column if not exists source_links text[] not null default '{}';
alter table mods.items add column if not exists channel_links text[] not null default '{}';

create index if not exists items_creator on mods.items (creator);
create index if not exists items_source_links on mods.items using gin (source_links);
create index if not exists items_channel_links on mods.items using gin (channel_links);

-- An update merges what it brings into what the row holds. rim-sentinel's state lives in memory
-- on its host, so after a reboot it sends an account with no name history and, when Steam leaves
-- the account out, with no name: the row keeps every name it had, and a known name and profile
-- link are never replaced by nothing.
create or replace function mods.merge_creator_names() returns trigger
language plpgsql set search_path = '' as $$
declare
  merged text[];
  n text;
begin
  merged := coalesce(old.previous_names, '{}');
  new.name := coalesce(new.name, old.name);
  new.profile_url := coalesce(new.profile_url, old.profile_url);
  foreach n in array coalesce(new.previous_names, '{}')
      || case when old.name is not null and old.name is distinct from new.name
              then array[old.name] else '{}'::text[] end loop
    if n is not null and not (n = any (merged)) then
      merged := merged || n;
    end if;
  end loop;
  new.previous_names := merged;
  return new;
end $$;

drop trigger if exists creators_merge_names on mods.creators;
create trigger creators_merge_names before update on mods.creators
  for each row execute function mods.merge_creator_names();

-- packages: every item that declares a packageId, from that item's newest version declaring it.
-- Continuations and re-uploads share packageIds, so one packageId can have several items.
create or replace view mods.packages with (security_invoker = on) as
select distinct on (v.package_id, v.workshop_id)
  v.package_id, v.workshop_id, i.title, v.name, v.author, v.supported_versions, v.uploaded_at, v.hcontent,
  i.creator, c.name as creator_name
from mods.versions v
join mods.items i using (workshop_id)
left join mods.creators c on c.steamid = i.creator
where v.package_id is not null
order by v.package_id, v.workshop_id, v.uploaded_at desc;

-- Row-level security with no policy, as in the logs tables: the API keys read nothing, the
-- secret key (service_role) and organization members do.
alter table mods.items enable row level security;
alter table mods.versions enable row level security;
alter table mods.creators enable row level security;

grant all on all tables in schema mods to service_role;
alter default privileges in schema mods grant all on tables to service_role;

-- Have the Data API see columns added above without waiting for its schema cache.
notify pgrst, 'reload schema';

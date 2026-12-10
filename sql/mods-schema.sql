-- The mods schema: RimWorld Workshop items and their versions,
-- read from what each version uploaded. rim-sentinel writes it; apply this file once in the
-- project's SQL editor, then add `mods` to the exposed schemas (Project Settings, Data API).
--
-- Only facts a mod or Steam publishes, each with when it was read. No subscriber counts (they
-- change constantly) and nothing about modders beyond the raw creator id and author text.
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
  checked_at      timestamptz not null default now()
);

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

-- packages: every item that declares a packageId, from that item's newest version declaring it.
-- Continuations and re-uploads share packageIds, so one packageId can have several items.
create or replace view mods.packages with (security_invoker = on) as
select distinct on (v.package_id, v.workshop_id)
  v.package_id, v.workshop_id, i.title, v.name, v.author, v.supported_versions, v.uploaded_at, v.hcontent
from mods.versions v
join mods.items i using (workshop_id)
where v.package_id is not null
order by v.package_id, v.workshop_id, v.uploaded_at desc;

-- Row-level security with no policy, as in the logs tables: the API keys read nothing, the
-- secret key (service_role) and organization members do.
alter table mods.items enable row level security;
alter table mods.versions enable row level security;

grant all on all tables in schema mods to service_role;
alter default privileges in schema mods grant all on tables to service_role;

-- Have the Data API see columns added above without waiting for its schema cache.
notify pgrst, 'reload schema';

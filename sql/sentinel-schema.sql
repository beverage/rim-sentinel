-- The sentinel schema: what rim-sentinel suspects about Workshop versions, and when it was
-- watching. Apply after sql/mods-schema.sql (events refer to mods.versions), once, in the
-- project's SQL editor, then add `sentinel` to the exposed schemas (Project Settings, Data API,
-- and press Save).
--
-- Suspicions only. Decisions about an alert (cleared, escalated, who was told) never go here.
--
-- Two audiences, split by table:
--   events        safe to show publicly: what changed, in keys and a plain-language summary
--   evidence      private: member names, method locations and strings read out of a mod's
--                 code; never shown publicly, behind a login when a hosted version exists
--   runs          when rim-sentinel was watching, and the gaps between

create schema if not exists sentinel;
grant usage on schema sentinel to service_role;

-- events: one row per event rim-sentinel raised on a version. A rescan under the same rule set
-- raises the same event again and merges into its row; under a new rule set it adds a row.
create table if not exists sentinel.events (
  id                bigint generated always as identity primary key,
  workshop_id       bigint not null,
  hcontent          text not null,
  kind              text not null check (kind in (
                      'alert',            -- an alert-level key the last version lacked
                      'first-code',       -- the first version that ships code at all
                      'gain',             -- review-level keys the last version lacked
                      'new-host',         -- web addresses the last version did not name
                      'new-assembly',     -- dll or exe names the last version did not ship
                      'repost',           -- a fresh item sharing a packageId or namespace with an older item by another creator
                      'creator-files',    -- a fresh item's keys whose files its own creator already ships in an older item
                      'bundle',           -- bundled interpreter files that match no upstream release
                      'bundle-unchecked'  -- bundled interpreter files the bundle check could not compare
                    )),
  level             text not null check (level in ('alert', 'review')),
  rules             text not null,        -- the rule set that raised it (profile.RULES)
  keys              text[] not null default '{}',  -- capability keys, hosts, assemblies or file entries, by kind
  summary           text,                 -- one plain-language sentence, written when raised; null for events sent before summaries existed
  previous_hcontent text,                 -- the version it was compared with; null for a baseline
  detail            jsonb not null default '{}',   -- kind-specific facts (repost matches, bundle counts); no code
  raised_at         timestamptz not null,
  sent_at           timestamptz not null default now(),
  unique (workshop_id, hcontent, kind, rules),
  foreign key (workshop_id, hcontent) references mods.versions (workshop_id, hcontent) on delete cascade
);

-- A table made before 'creator-files' was a kind: replace its kind check, whatever it is named.
do $$
declare c text;
begin
  for c in select conname from pg_constraint
           where conrelid = 'sentinel.events'::regclass and contype = 'c'
             and pg_get_constraintdef(oid) like '%first-code%' loop
    execute format('alter table sentinel.events drop constraint %I', c);
  end loop;
end $$;
alter table sentinel.events add constraint events_kind_check check (kind in (
  'alert', 'first-code', 'gain', 'new-host', 'new-assembly', 'repost', 'creator-files', 'bundle',
  'bundle-unchecked'));

create index if not exists events_raised on sentinel.events (raised_at desc);
create index if not exists events_item on sentinel.events (workshop_id, raised_at desc);
create index if not exists events_alerts on sentinel.events (raised_at desc) where level = 'alert';

-- evidence: the findings behind an event, one row per hit. For an event's alert-level keys,
-- every hit; for its other keys, up to 3. Private: see the header.
create table if not exists sentinel.evidence (
  event_id   bigint not null references sentinel.events (id) on delete cascade,
  n          integer not null,             -- the hit's place among the event's evidence, from 0
  key        text not null,                -- the capability key it supports
  tier       text not null check (tier in ('alert', 'review', 'note')),
  class      text not null,                -- the scanner's finding class (process, network, native, url, ...)
  what       text,                         -- what was found: a member, a P/Invoke, a host, a file description
  location   text,                         -- where in the assembly: type and method
  context    text,                         -- strings beside it, cut to 500 characters
  file       text,                         -- the file in the version it came from
  primary key (event_id, n)
);

create index if not exists evidence_key on sentinel.evidence (key);

-- runs: one row per run of the watch. covered_from..covered_to is the stretch of Steam's
-- listing the run's poll read (its checkpoint, less the read-back margin, to the newest upload
-- it saw); a run whose poll failed has neither.
create table if not exists sentinel.runs (
  id            bigint generated always as identity primary key,
  host          text not null,               -- the machine that ran it
  started_at    timestamptz not null,
  ended_at      timestamptz,                 -- null while running, or when it never finished
  outcome       text check (outcome in (
                  'ok',                      -- polled, scanned what the budget allowed, synced
                  'partial',                 -- polled, then stopped early (a refused Steam login, a Supabase error)
                  'failed',                  -- did not poll (self-test failed, Steam unreachable)
                  'skipped'                  -- did not start (run lock held, or a unit named by YIELD_TO running)
                )),
  resumed_from  text check (resumed_from in ('local', 'supabase', 'default')),  -- where its checkpoint came from
  covered_from  timestamptz,
  covered_to    timestamptz,
  selftest      boolean,                     -- whether the canary tripped every class it should
  queued        integer,                     -- versions the poll queued
  reconciled    integer,                     -- versions queued because Steam's current version was missing from mods.versions
  scanned       integer,
  failed        integer,
  queue_left    integer,                     -- versions still waiting when it ended
  events        integer,                     -- events raised
  rules         text,                        -- the rule set it scanned under
  build         text,                        -- the rim-sentinel commit deployed
  note          text,                        -- the error that ended it early, if any
  check (covered_from is null or covered_to is null or covered_from <= covered_to)
);

create index if not exists runs_started on sentinel.runs (started_at desc);
create index if not exists runs_covered on sentinel.runs (covered_to desc) where covered_to is not null;

-- coverage_gaps: stretches of Steam's listing no run read. Each run's window is merged with
-- every window that began before it; a gap is where the next window starts after everything
-- before it had ended. Uploads in a gap reach the watch only as the item's current version.
create or replace view sentinel.coverage_gaps with (security_invoker = on) as
with w as (
  select covered_from, covered_to,
         max(covered_to) over (order by covered_from, covered_to
                               rows between unbounded preceding and 1 preceding) as reached
  from sentinel.runs
  where covered_from is not null and covered_to is not null
)
select reached as gap_from, covered_from as gap_to, covered_from - reached as length
from w
where reached is not null and covered_from > reached
order by gap_from;

-- Row-level security with no policy, as in mods: the API keys read nothing, the secret key
-- (service_role) and organization members do. A hosted version adds read policies on events
-- and runs only.
alter table sentinel.events enable row level security;
alter table sentinel.evidence enable row level security;
alter table sentinel.runs enable row level security;

grant all on all tables in schema sentinel to service_role;
grant usage, select on all sequences in schema sentinel to service_role;
alter default privileges in schema sentinel grant all on tables to service_role;
alter default privileges in schema sentinel grant usage, select on sequences to service_role;

"""rim-sentinel: watch RimWorld's Workshop for updates that gain dangerous capabilities.

    rim-sentinel run [--budget-min 25]   self-test, poll, scan the queue, read missing About.xml
                                         files, send to Supabase, write today's digest
    rim-sentinel poll [--since-hours 2]  queue every version uploaded since the checkpoint
    rim-sentinel scan [--budget-min M] [--limit N]
    rim-sentinel baseline --top N        queue the current version of the N most subscribed items
    rim-sentinel rescan ITEM...          queue each item's newest version to be scanned again
                                         (after a rule change), compared with the one before it
    rim-sentinel bundle ITEM [--hcontent H] [--manifest FILE] [--build YYYYMMDD] [--bytecode]
                                         compare the item's bundled Python with PyPI and
                                         python-build-standalone, from Steam's manifest alone;
                                         --bytecode also fetches the unmatched .pyc caches to
                                         read their headers
    rim-sentinel about [--limit N]       read About.xml for versions scanned before it was read
    rim-sentinel sync                    send finished versions to the mods schema in Supabase
    rim-sentinel sizes [--dry-run]       fill file_size in Supabase for versions sent without it
    rim-sentinel selftest                scan the canary mod; exit 3 unless it trips what it should
    rim-sentinel report [--day YYYY-MM-DD]
    rim-sentinel status
"""

import argparse
import fcntl
import json
import re
import shutil
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from . import archives, bundle, config, pipeline, remote, report, steam
from .fetch import DepotDownloader, LoginRefused, ModScan, ScanError, parse_manifest
from .store import Store

CANARY_ALERTS = {"bundled-interpreter", "disguised-binary", "exfil-endpoint", "mining", "process", "script-host",
                 "secret-path", "secrets", "unreadable"}
CANARY_MIN_CLASSES = 30
# Script hosts the canary uses: each must be found by call, as a type its stand-in library
# defines, and as a type the canary references.
CANARY_ENGINES = {"PowerShell", "IronPython", "IronRuby", "DLR", "JavaScript", "ClearScript", "JScript", "Lua",
                  "Python.NET", "C# script"}
# Findings the canary must trip from a place a plain scan does not read: (class, start of the
# file's path). Inside its zip; inside its PyInstaller app; in a UTF-16 script's text; in each
# malformed assembly (scanner/canary/crafted), which the scan reads past. The late-pass one keeps
# its process alert, and its shell string, which sits after a string heap entry that runs past the
# heap's end; the desync one keeps its webhook address, hidden from a walk of the heap by an entry
# whose length stays inside it. near-limit-sig is well formed, at the deepest signature the scan
# decodes.
CANARY_IN = {
    ("bundled-interpreter", "engine/packed.zip/"),
    ("bundled-interpreter", "engine/app.exe.pyinstaller/"),
    ("mining", "engine/app.exe.pyinstaller/PYZ.pyz/"),
    ("mining", "tools/pool.ps1"),
    ("unreadable", "crafted/bad-import.dll"),
    ("unreadable", "crafted/bad-stream-count.dll"),
    ("unreadable", "crafted/deep-sig.dll"),
    ("unreadable", "crafted/desync.dll"),
    ("exfil-endpoint", "crafted/desync.dll"),
    ("obfuscation", "crafted/bad-switch.dll"),
    ("unreadable", "crafted/self-nested.dll"),
    ("unreadable", "crafted/self-scoped-ref.dll"),
    ("unreadable", "crafted/self-spec.dll"),
    ("unreadable", "crafted/late-pass.dll"),
    ("process", "crafted/late-pass.dll"),
    ("shell-string", "crafted/late-pass.dll"),
}
# Findings of routes whose class another canary entry already trips: (class, what).
CANARY_FINDINGS = {
    ("bundled-interpreter", "PowerShell interpreter"),
    ("script-host", "PowerShell: System.Management.Automation"),
    ("shell-string", "iex"),
    ("process", "Microsoft.VisualBasic.Interaction::Shell (shell command in the same method)"),
    ("archive", "entry path leaves the archive"),
    ("namespace", "ModScanCanary"),   # the repost check's namespaces
}
# Methods where a class must and must not be found: (class, method).
CANARY_AT = {
    ("open-url", "ModScanCanary.NeverCalled::Help"),
    ("process", "ModScanCanary.NeverCalled::HelpAndMore"),
    ("process", "ModScanCanary.NeverCalled::StartLiteral"),
    ("process", "ModScanCanary.NeverCalled::LogThenStart"),
    ("process", "ModScanCanary.NeverCalled::UrlAsArgument"),
    ("process", "ModScanCanary.NeverCalled::EitherOr"),
    ("process", "ModScanCanary.NeverCalled::OrElse"),
    # The malformed assemblies' shell commands, found in the method body that holds the bad part,
    # not only as a reference no call reached. self-nested.dll's method has no name to give.
    ("process", "(method #1)"),
    ("process", "Crafted.SpecCaller::Call"),
    ("process", "Crafted.DeepCaller::Call"),
    ("process", "Crafted.BadImport::Run"),
    # The signature at the bound, decoded to its last parameter: a string, so the call opens a web
    # address and starts no process.
    ("open-url", "Crafted.NearLimit::Call"),
}
CANARY_NOT_AT = {("process", "ModScanCanary.NeverCalled::Help"), ("process", "Crafted.NearLimit::Call")}
HOST_ROUTES = (("call", lambda w: "::" in w), ("defines", lambda w: ": defines " in w),
               ("references", lambda w: ": references " in w))


def today():
    return datetime.now(UTC).strftime("%Y-%m-%d")


@contextmanager
def lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True


def say(cfg, msg):
    print(pipeline.log(cfg, msg), flush=True)


def need_tools(cfg, *paths):
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise SystemExit("missing: " + ", ".join(missing) + " (deploy/deploy.sh builds them into build/)")


def selftest(cfg):
    need_tools(cfg, cfg.modscan, cfg.canary)
    scanner = ModScan(cfg.dotnet, cfg.modscan, cfg.known, cfg.data / "home")
    out = cfg.data / "selftest"
    # A copy, with its zips opened as a version's are.
    mod, held = cfg.data / "selftest-mod", cfg.data / "selftest-zips"
    for d in (mod, held):
        shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(cfg.canary, mod)
    try:
        zips = [p.relative_to(mod).as_posix() for p in mod.rglob("*.zip") if p.is_file()]
        found, _ = archives.lay_out(mod, zips, cfg.cap_bytes, held)
        findings = scanner.scan(mod, out) + found
    except ScanError as e:
        return False, f"self-test: scanner failed: {e}"
    finally:
        for d in (mod, held):
            shutil.rmtree(d, ignore_errors=True)
    classes = {f["Class"] for f in findings if f["Tier"] in ("alert", "review")}
    missing = canary_gaps(findings)
    ok = not missing and len(classes) >= CANARY_MIN_CLASSES
    return ok, (f"self-test {'passed' if ok else 'FAILED'}: canary tripped {len(classes)} alert and review classes"
                + ("" if not missing else f", missing: {missing}"))


def canary_gaps(findings):
    """What the canary should have tripped and did not, and what it tripped where it should not."""
    alerts = {f["Class"] for f in findings if f["Tier"] == "alert"}
    missing = [f"alert {c}" for c in sorted(CANARY_ALERTS - alerts)]
    hosts = [f["What"] for f in findings if f["Class"] == "script-host"]
    for route, picks in HOST_ROUTES:
        engines = {w.split(":", 1)[0] for w in hosts if picks(w)}
        missing += [f"script-host {route} {e}" for e in sorted(CANARY_ENGINES - engines)]
    have = {(f["Class"], f["What"]) for f in findings}
    missing += [f"{c} {w}" for c, w in sorted(CANARY_FINDINGS - have)]
    for cls, prefix in sorted(CANARY_IN):
        if not any(f["Class"] == cls and (f.get("File") or "").replace("\\", "/").startswith(prefix) for f in findings):
            missing.append(f"{cls} in {prefix}")
    at = {(f["Class"], f.get("Where")) for f in findings}
    missing += [f"{c} at {w}" for c, w in sorted(CANARY_AT - at)]
    return missing + [f"{c} wrongly at {w}" for c, w in sorted(CANARY_NOT_AT & at)]


def poll(cfg, store, since_hours=2.0, margin=3600, now=None):
    if not cfg.api_key:
        raise SystemExit("no Steam Web API key: set STEAM_API_KEY in ~/.config/rim-sentinel/env")
    now = now or int(time.time())
    cp = store.get("checkpoint")
    since = int(cp) if cp else int(now - since_hours * 3600)
    items, pages = steam.recent(cfg.api_key, since, margin)
    newest, added, skipped = since, {"update": 0, "new": 0, "first-seen": 0}, 0
    for it in items:
        newest = max(newest, it["time_updated"])
        if not steam.scannable(it):
            skipped += 1
            continue
        if store.known(it["id"]):
            why = "update"
        elif it["time_created"] >= since - margin:
            why = "new"
        else:
            why = "first-seen"
        if store.enqueue(it, why, now):
            added[why] += 1
    store.put("checkpoint", newest)
    return (f"poll: {pages} pages, {len(items)} items published or updated since {pipeline.utc(since - margin)}; "
            f"queued {added['update']} updates, {added['new']} new items, {added['first-seen']} first seen; "
            f"{skipped} not scannable")


def connect(cfg):
    """The mods schema in Supabase, or None (said once) when it is not configured or not reachable."""
    if not (cfg.supabase_url and cfg.supabase_key):
        say(cfg, "supabase: not configured (SUPABASE_URL, SUPABASE_SECRET_KEY); nothing sent")
        return None
    r = remote.Remote(cfg.supabase_url, cfg.supabase_key)
    try:
        r.check()
    except remote.RemoteError as e:
        say(cfg, f"supabase: {e}; finished versions wait for a later run")
        return None
    return r


def fetcher_for(cfg):
    need_tools(cfg, cfg.depotdownloader)
    return DepotDownloader(cfg.dotnet, cfg.depotdownloader, cfg.data / "home", login_gap=cfg.login_gap)


def scan(cfg, store, budget_s, limit=None, remote_db=None, fetcher=None):
    need_tools(cfg, cfg.depotdownloader, cfg.modscan)
    fetcher = fetcher or fetcher_for(cfg)
    scanner = ModScan(cfg.dotnet, cfg.modscan, cfg.known, cfg.data / "home")
    deadline, n = time.time() + budget_s, 0
    while time.time() < deadline and (not limit or n < limit):
        rows = store.queued(1, now=int(time.time()))
        if not rows:
            break
        try:
            say(cfg, pipeline.process(cfg, store, fetcher, scanner, rows[0], remote=remote_db, until=deadline))
        except LoginRefused as e:
            say(cfg, f"scan stopped: Steam refused the login ({e}); the queue waits for the next run")
            return n, False
        n += 1
    return n, True


def about(cfg, store, budget_s, limit=None, fetcher=None):
    """Read About.xml for versions finished before it was read, most subscribed items first."""
    fetcher = fetcher or fetcher_for(cfg)
    deadline, n = time.time() + budget_s, 0
    for row in store.missing_about(limit or 100000):
        if time.time() >= deadline:
            break
        try:
            say(cfg, pipeline.fill_about(cfg, store, fetcher, row))
        except LoginRefused as e:
            say(cfg, f"about stopped: Steam refused the login ({e})")
            break
        n += 1
    return n


def sync(cfg, store, remote_db):
    if remote_db is None:
        return
    done = {}
    try:
        n, items = remote.sync(store, remote_db, int(time.time()), done=done)
        say(cfg, f"supabase: sent {n} versions" + (f", and the details of {items} items" if items else ""))
    except remote.RemoteError as e:
        say(cfg, f"supabase: send stopped after {done.get('versions', 0)} versions and {done.get('items', 0)} items: "
                 f"{e}; {store.unsynced_count()} versions and {store.unsynced_item_count()} items wait for a later run")


def sizes(cfg, store, remote_db, dry_run=False):
    """Fill file_size for versions in Supabase that lack it: from local state, else from Steam."""
    if remote_db is None:
        return 1
    details = (lambda ids: steam.details(cfg.api_key, ids)) if cfg.api_key else None
    try:
        found, source, left = remote.backfill_sizes(store, remote_db, details, write=not dry_run)
    except (remote.RemoteError, steam.SteamError) as e:
        say(cfg, f"sizes: stopped: {e}")
        return 1
    say(cfg, f"sizes: {'would fill' if dry_run else 'filled'} {len(found)} versions ({source['local']} from local "
             f"state, {source['steam']} from Steam); {len(left)} left"
             + ("" if cfg.api_key else " (no Steam Web API key, so local state only)"))
    for i, h in left[:20]:
        print(f"  no size: {i} {h} (not in local state, and not the item's current version on Steam)")
    return 0


def bundle_check(cfg, store, args):
    """Print and keep the bundle check of one version; the manifest comes from Steam unless given."""
    if not re.fullmatch(r"[0-9]+", args.item):
        raise SystemExit(f"{args.item!r} is not a Workshop item id")
    fetcher = None

    def steam():  # one DepotDownloader, so its gap between logins holds across both calls
        nonlocal fetcher
        fetcher = fetcher or fetcher_for(cfg)
        return fetcher

    if args.manifest:
        text = args.manifest.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"_([0-9]+)\.txt$", args.manifest.name)
        h = args.hcontent or (m.group(1) if m else "unknown")
    else:
        row = None if args.hcontent else store.newest_done(args.item)
        h = args.hcontent or (str(row["hcontent"]) if row else None)
        if not h:
            raise SystemExit(f"{args.item} is not in the watch; pass --hcontent")
        if not re.fullmatch(r"[0-9]+", h):
            raise SystemExit(f"{h!r} is not a manifest id")
        work = cfg.data / "work" / f"bundle_{args.item}_{h}"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        try:
            text = steam().manifest(h, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if args.bytecode and h == "unknown":
        raise SystemExit("--bytecode needs the manifest id: pass --hcontent")

    def headers(paths):
        work = cfg.data / "work" / f"bundle_{args.item}_{h}_pyc"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        try:
            steam().download(h, paths, work / "mod", work)
            out = {}
            for path in paths:
                with open(work / "mod" / path, "rb") as f:
                    out[path] = f.read(16)
            return out
        finally:
            shutil.rmtree(work, ignore_errors=True)

    files = parse_manifest(text)
    result = bundle.check(files, cache=cfg.data / "upstream", build=args.build,
                          log=lambda msg: print(msg, file=sys.stderr, flush=True),
                          bytecode=headers if args.bytecode else None)
    out = cfg.data / "bundles" / f"{args.item}_{h}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, sort_keys=True))
    print(bundle.render(args.item, h, result, {f.path: f.size for f in files}))
    parts = [bundle.counts(rt) for rt in result["runtimes"]]
    say(cfg, f"bundle: {args.item} {h}: "
             + ("; ".join(f"{a} identical, {b} differ, {c} from no upstream archive" for a, b, c, _ in parts)
                or "no bundled Python") + f"; {out}")
    return 0


def digits(n):
    def check(s):
        if not re.fullmatch(rf"[0-9]{{{n}}}" if n else r"[0-9]+", s):
            raise argparse.ArgumentTypeError(f"{s!r}: expected {n or 'some'} digits")
        return s
    return check


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rim-sentinel", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--budget-min", type=float, default=25)
    p = sub.add_parser("poll")
    p.add_argument("--since-hours", type=float, default=2)
    s = sub.add_parser("scan")
    s.add_argument("--budget-min", type=float, default=25)
    s.add_argument("--limit", type=int)
    b = sub.add_parser("baseline")
    b.add_argument("--top", type=int, required=True)
    a = sub.add_parser("about")
    a.add_argument("--budget-min", type=float, default=25)
    a.add_argument("--limit", type=int)
    rs = sub.add_parser("rescan")
    rs.add_argument("items", nargs="+")
    bu = sub.add_parser("bundle")
    bu.add_argument("item")
    bu.add_argument("--hcontent", type=digits(0))
    bu.add_argument("--manifest", type=Path, help="a DepotDownloader -manifest-only listing; no Steam login")
    bu.add_argument("--build", type=digits(8), help="python-build-standalone build date, if the BUILD file's hash names none")
    bu.add_argument("--bytecode", action="store_true", help="fetch the unmatched .pyc caches and read their headers")
    sub.add_parser("sync")
    sz = sub.add_parser("sizes")
    sz.add_argument("--dry-run", action="store_true", help="count what would be filled, write nothing")
    sub.add_parser("selftest")
    rp = sub.add_parser("report")
    rp.add_argument("--day", default=None)
    sub.add_parser("status")
    args = ap.parse_args(argv)

    cfg = config.load()
    cfg.data.mkdir(parents=True, exist_ok=True)

    if args.cmd == "selftest":
        ok, msg = selftest(cfg)
        say(cfg, msg)
        return 0 if ok else 3

    with lock(cfg.data / "run.lock") as held:
        if not held and args.cmd not in ("status", "report") and not (args.cmd == "bundle" and args.manifest and not args.bytecode):
            print("another rim-sentinel command holds the lock; nothing done")
            return 0
        store = Store(cfg.db)
        try:
            if args.cmd == "run":
                started = time.time()
                ok, msg = selftest(cfg)
                say(cfg, msg)
                if not ok:
                    pipeline.raise_alert(cfg, "selftest", "scanner", {
                        "title": "the scanner's self-test failed", "subs": 0, "previous": None,
                        "time_updated": int(time.time()), "keys": [], "samples": {}}, int(time.time()))
                    return 3
                say(cfg, poll(cfg, store))
                remote_db = connect(cfg)
                fetcher = fetcher_for(cfg)
                left = args.budget_min * 60 - (time.time() - started)
                n, drained = scan(cfg, store, left, remote_db=remote_db, fetcher=fetcher)
                if drained and store.counts().get("queued", 0) == 0:
                    about(cfg, store, args.budget_min * 60 - (time.time() - started), fetcher=fetcher)
                for line in pipeline.retry_bundles(cfg, store, started + args.budget_min * 60):
                    say(cfg, line)
                sync(cfg, store, remote_db)
                path = report.write(cfg, store, today())
                say(cfg, f"run: scanned {n} versions in {time.time() - started:.0f} s; "
                         f"queue {json.dumps(store.counts(), sort_keys=True)}; digest {path}")
            elif args.cmd == "poll":
                say(cfg, poll(cfg, store, args.since_hours))
            elif args.cmd == "scan":
                n, _ = scan(cfg, store, args.budget_min * 60, args.limit, remote_db=connect(cfg))
                say(cfg, f"scan: {n} versions; queue {json.dumps(store.counts(), sort_keys=True)}")
            elif args.cmd == "about":
                n = about(cfg, store, args.budget_min * 60, args.limit)
                say(cfg, f"about: read {n}; {len(store.missing_about(100000))} still to read")
            elif args.cmd == "sync":
                sync(cfg, store, connect(cfg))
            elif args.cmd == "sizes":
                return sizes(cfg, store, connect(cfg), args.dry_run)
            elif args.cmd == "baseline":
                if not cfg.api_key:
                    raise SystemExit("no Steam Web API key")
                now, added = int(time.time()), 0
                for it in steam.top(cfg.api_key, args.top):
                    if steam.scannable(it) and store.enqueue(it, "baseline", now):
                        added += 1
                say(cfg, f"baseline: queued {added} of the {args.top} most subscribed items")
            elif args.cmd == "rescan":
                now = int(time.time())
                for item_id in args.items:
                    h = store.rescan(item_id, now)
                    say(cfg, f"rescan: {item_id} {h} queued" if h else f"rescan: {item_id} has no finished version")
            elif args.cmd == "bundle":
                return bundle_check(cfg, store, args)
            elif args.cmd == "report":
                print(report.write(cfg, store, args.day or today()))
            elif args.cmd == "status":
                cp = store.get("checkpoint")
                print(f"data: {cfg.data}")
                print(f"checkpoint: {pipeline.utc(int(cp)) if cp else 'none (first poll reads 2 hours back)'}")
                print(f"versions: {json.dumps(store.counts(), sort_keys=True)}")
                print(f"not yet in Supabase: {store.unsynced_count()} versions, {store.unsynced_item_count()} items; "
                      f"About.xml still to read: {len(store.missing_about(100000))}")
                print(f"lock: {'free' if held else 'held by a running command'}")
        finally:
            store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

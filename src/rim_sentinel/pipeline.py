"""One queued version from listing to verdict: fetch its code, scan it, compare it, record it.

A version is compared with the item's last finished version: from local state, or, when that has
none (a data folder in memory is cleared on reboot), from the mods schema in Supabase. Code files
are compared by a digest of their paths and SHA-1s, so a version that changed no code file downloads
nothing but its About.xml, and that only when the About.xml itself changed. Zip archives count as
code here: they are downloaded with it, and their entries are scanned in their place (archives.py).

A scanned version that ships a Python interpreter also has its bundled Python compared with
PyPI, python-build-standalone and python.org (bundle.py). That runs on every such version, not
only the one that first gained the interpreter: an update that edits a module inside the bundle
gains no capability, and this comparison is what sees it. A Python inside a zip or a PyInstaller
app is compared from the hashes taken as its entries were laid out (archives.py); a python.org
build is matched by the version its python3XY.dll carries, read while the download is at hand.
"""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import time
from datetime import UTC, datetime
from xml.sax.saxutils import escape

from . import about as about_xml
from . import archives, bundle, disclosure, events, profile, repost, sibling, steam
from .fetch import FetchError, LoginRefused, ManifestFile, ScanError, parse_manifest, select
from .remote import RemoteError, previous_from_remote

LINK = "https://steamcommunity.com/sharedfiles/filedetails/?id={}"
PYTHON_KEY = "bundled-interpreter|Python interpreter|"
BUNDLE_TRIES = 24  # checks of one version that did not reach upstream, before it is left


def utc(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M UTC")


def log(cfg, msg):
    line = f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}"
    cfg.data.mkdir(parents=True, exist_ok=True)
    with open(cfg.data / "run.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return line


def code_digest(code):
    h = hashlib.sha256()
    for path in sorted(code):
        h.update(f"{path}\t{code[path]}\n".encode())
    return h.hexdigest()


def write_json(path, obj):
    """Write through a temporary file, so a run killed mid-write leaves the old file whole."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj), encoding="utf-8")
    os.replace(tmp, path)


def read_heads(dest, paths):
    """The first 16 bytes of each downloaded file; a file the size cap left out is skipped."""
    out = {}
    for p in paths:
        try:
            with open(dest / p, "rb") as f:
                out[p] = f.read(16)
        except OSError:
            pass
    return out


def write_stub_about(dest, title):
    """mod-scan treats a folder with About/About.xml as one mod; give it one when none was fetched."""
    about = dest / "About"
    about.mkdir(parents=True, exist_ok=True)
    (about / "About.xml").write_text(
        f"<ModMetaData><name>{escape(title or 'unnamed')}</name></ModMetaData>\n", encoding="utf-8")


def has_about(dest):
    if not dest.is_dir():
        return False
    for d in dest.iterdir():
        if d.is_dir() and d.name.lower() == "about":
            return any(f.name.lower() == "about.xml" for f in d.iterdir())
    return False


def find_reposts(cfg, store, remote, row, package_id, namespaces):
    """Keys for what a fresh item's first version shares with older items by other creators,
    from local state and, when there is one, Supabase."""
    mine = repost.own_namespaces(namespaces)
    if not package_id and not mine:
        return []
    rows = store.sharing(package_id, mine)
    if remote is not None:
        try:
            rows += remote.sharing([package_id], mine)
        except RemoteError as e:
            log(cfg, f"{row['id']} {row['hcontent']} repost check read local state only: {e}")
    me = {"id": row["id"], "creator": row["creator"], "created": row["created"], "package_id": package_id,
          "ns": mine}
    return repost.matches(me, repost.merge(rows))


def sibling_files(cfg, fetcher, hcontent, work):
    """{path: sha1} of another item's version, from its manifest, kept under siblings/ so a creator
    who uploads several new items costs one login per older item."""
    cache = cfg.data / "siblings" / f"{hcontent}.json"
    try:
        return json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    d = work / "sibling" / hcontent
    d.mkdir(parents=True, exist_ok=True)
    out = {f.path: f.sha1 for f in parse_manifest(fetcher.manifest(hcontent, d))}
    cache.parent.mkdir(parents=True, exist_ok=True)
    write_json(cache, out)
    return out


def find_creator_files(cfg, store, fetcher, row, files, findings, keys, work, until=None):
    """Which of `keys` a fresh item's first version carries only in files its own creator already
    ships in an older item (sibling.py). Returns ({key: [item labels]}, [{"id", "title", "files"}]
    for each older item holding a file behind one of those keys, with how many of the version's files
    it holds, [notes for the log]). Items rim-sentinel has scanned cost
    nothing; others cost one manifest each, at most cfg.sibling_max, most alike by title first,
    and none once the run's budget (`until`) is spent."""
    mine = {f.path: f.sha1 for f in files}
    need = sibling.wanted(keys, findings, mine)
    notes = []
    if not need or not row["creator"]:
        return {}, [], notes
    me = {"id": row["id"], "creator": row["creator"], "created": row["created"], "title": row["title"]}
    local = {r["id"]: r for r in store.by_creator(row["creator"])}
    items = {i: {"id": i, "title": r["title"], "created": r["created"], "subs": r["subs"], "creator": r["creator"],
                 "hcontent": r["hcontent"]} for i, r in local.items()}
    if cfg.api_key and cfg.sibling_max > 0:
        try:
            for it in steam.user_files(cfg.api_key, row["creator"]):
                items[it["id"]] = {"id": it["id"], "title": it["title"], "created": it["time_created"] or None,
                                   "subs": it["subs"], "creator": it["creator"], "hcontent": it["hcontent"]}
        except steam.SteamError as e:
            notes.append(f"creator's items not listed: {e}")
    order = sibling.older_siblings(me, list(items.values()))
    theirs, meta = {}, {}
    for it in order:  # first what local state holds, whatever version of the item it holds
        if it["id"] in local:
            lab = sibling.label(it)
            theirs[lab] = set(json.loads(local[it["id"]]["files"] or "{}").values())
            meta[lab] = it
    fetched = 0
    for it in order:  # then current manifests from Steam, while anything is unexplained
        if set(need) <= set(sibling.explain(need, theirs)):
            break
        if it["id"] in local and local[it["id"]]["hcontent"] == it["hcontent"]:
            continue
        if fetched >= cfg.sibling_max or (until and time.time() >= until):
            break
        fetched += 1
        lab = sibling.label(it)
        try:
            theirs[lab] = theirs.get(lab, set()) | set(sibling_files(cfg, fetcher, it["hcontent"], work).values())
            meta[lab] = it
        except FetchError as e:
            notes.append(f"{it['id']} {it['hcontent']} manifest not read: {e}")
    explained = sibling.explain(need, theirs)
    holders = {lab for labs in explained.values() for lab in labs}
    shared = [{"id": meta[lab]["id"], "title": meta[lab]["title"], "files": sibling.matched_files(mine, theirs[lab])}
              for lab in sorted(holders)]
    return explained, shared, notes


def find_previous(cfg, store, remote, item_id, h, time_updated):
    """The version to compare with, and where it came from: (dict, "local" | "supabase") or (None, None)."""
    row = store.previous(item_id, h, time_updated)
    if row:
        meta = json.loads(row["meta"] or "{}")
        files = json.loads(row["files"] or "{}")
        return {"hcontent": row["hcontent"], "profile": json.loads(row["profile"]),
                "code_digest": meta.get("code_digest") or code_digest(files),
                "about": meta.get("about"), "about_sha1": meta.get("about_sha1")}, "local"
    if remote is not None:
        try:
            r = remote.latest(item_id, h, time_updated)
        except RemoteError as e:
            log(cfg, f"{item_id} {h} no earlier version read from Supabase: {e}")
            return None, None
        if r:
            return previous_from_remote(r), "supabase"
    return None, None


def process(cfg, store, fetcher, scanner, row, now=None, remote=None, until=None):
    """Scan one queued version. Returns a one-line summary for the log. `until` (epoch seconds)
    is the end of the run's budget, which a bundle check does not fetch past."""
    now = now or int(time.time())
    item_id, h, title = row["id"], row["hcontent"], row["title"]
    prev, source = find_previous(cfg, store, remote, item_id, h, row["time_updated"])
    against = f"{prev['hcontent']}{' from Supabase' if source == 'supabase' else ''}" if prev else None

    work = cfg.data / "work" / f"{item_id}_{h}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        try:
            files = parse_manifest(fetcher.manifest(h, work))
        except LoginRefused:
            raise
        except FetchError as e:
            status = store.fail(item_id, h, f"manifest: {e}", now)
            return f"{item_id} {h} manifest failed ({status}): {e}"

        sel = select(files, cfg.cap_bytes, cfg.archive_bytes)
        zips = {f.path: f.sha1 for f in sel.archives}
        code = {**{f.path: f.sha1 for f in sel.code}, **zips}
        digest = code_digest(code)
        about_file = about_xml.find(files)
        code_bytes = sum(f.size for f in sel.code)
        meta = {
            "files": len(files), "code": len(sel.code), "code_bytes": code_bytes,
            "zips": len(zips), "zip_bytes": sum(f.size for f in sel.archives),
            "inert": len(sel.inert), "inert_bytes": sum(f.size for f in sel.inert),
            "capped": [f.path for f in sel.capped][:50], "code_digest": digest,
            "about_sha1": about_file.sha1 if about_file else None,
        }

        # A rescan reads the code again even when it matches the last version's.
        code_same = prev is not None and prev["code_digest"] == digest and row["why"] != "rescan"
        # An About.xml read before its links were is read again.
        about_same = (prev is not None and about_file is not None and prev.get("about") is not None
                      and "links" in prev["about"] and prev.get("about_sha1") == about_file.sha1)
        about_big = about_file is not None and about_file.size > about_xml.MAX_BYTES
        fetch = [] if code_same else list(code)
        # New code may gain identity-send or log-send, whose check reads About.xml's description,
        # so the file comes with it; it is small and rides the same download.
        if about_file is not None and not about_big and (not about_same or (code and not code_same)):
            fetch.append(about_file.path)

        dest = work / "mod"
        if fetch:
            try:
                fetcher.download(h, fetch, dest, work)
            except LoginRefused:
                raise
            except FetchError as e:
                status = store.fail(item_id, h, f"download: {e}", now)
                return f"{item_id} {h} download failed ({status}): {e}"

        if about_file is None:
            meta["about"] = about_xml.empty("missing")
        elif about_big:
            meta["about"] = about_xml.empty("too large")
        elif about_same:
            meta["about"] = prev["about"]
        else:
            meta["about"] = about_xml.parse((dest / about_file.path).read_bytes())
        pid = meta["about"].get("package_id") or "no packageId"

        if code_same:
            meta["carried_from"] = prev["hcontent"]
            store.finish(item_id, h, "carried", prev["profile"], code, meta, now)
            return f"{item_id} {h} [{pid}] code unchanged since {against} ({len(files)} files)"

        findings = archives.left_out(sel.capped)
        inner = {}
        if code:
            # Entries laid out count against what the code left of the version's cap.
            found, opened = archives.lay_out(dest, zips, max(0, cfg.cap_bytes - code_bytes), work / "zips", inner)
            if opened:
                meta["archives"] = opened
            findings += found
        if code:
            if not has_about(dest):
                write_stub_about(dest, title)
            try:
                findings = scanner.scan(dest, work / "out") + findings
            except ScanError as e:
                status = store.fail(item_id, h, f"scan: {e}", now)
                return f"{item_id} {h} scan failed ({status}): {e}"

        cur = profile.build(findings, profile.assemblies(code))
        new_item = prev is None and profile.fresh(row["created"], row["time_updated"])
        d = profile.diff(prev["profile"] if prev else None, cur, new_item)
        evs = profile.events(d)
        creator = {}
        if new_item and (d["alert"] or d["review"]):
            explained, siblings, notes = find_creator_files(cfg, store, fetcher, row, files, findings,
                                                            d["alert"] + d["review"], work, until)
            for n in notes:
                log(cfg, f"{item_id} {h} creator-files check: {n}")
            if explained:
                creator = explained
                evs = profile.events(dict(d, review=[k for k in d["review"] if k not in explained]))
                evs.append(("creator-files", sorted(explained)))
                meta["creator_files"] = {"keys": explained, "items": siblings}
        if new_item:
            shared = find_reposts(cfg, store, remote, row, meta["about"].get("package_id"), cur["ns"])
            if shared:
                evs.append(("repost", shared))
        meta["baseline"] = d["baseline"]
        if new_item:
            meta["new_item"] = True
        if prev:
            meta["previous"] = prev["hcontent"]
        store.finish(item_id, h, "scanned", cur, code, meta, now)

        told = None
        for kind, keys in evs:
            capability = kind in ("alert", "gain", "new-host", "creator-files")
            detail = {"keys": keys, "samples": profile.samples(findings, keys) if capability else {},
                      "title": title, "subs": row["subs"], "previous": prev["hcontent"] if prev else None,
                      "time_updated": row["time_updated"]}
            if kind in ("alert", "gain") and disclosure.wanted(keys):
                if told is None:
                    told = disclose(cfg, item_id, dest / about_file.path if about_file else None)
                detail["disclosure"] = told
            if kind in ("alert", "creator-files") and any(k in creator for k in keys):
                detail["creator_files"] = {k: creator[k] for k in keys if k in creator}
            if kind == "creator-files":
                detail["items"] = meta["creator_files"]["items"]
            proof = events.evidence(findings, keys, cur["keys"]) if capability else []
            store.event(now, item_id, h, kind, detail, rules=profile.RULES,
                        summary=events.summary(kind, keys, detail["previous"], detail), evidence=proof)
            if kind == "alert":
                raise_alert(cfg, item_id, h, detail, now, evidence=proof)

        tag = "baseline" if d["baseline"] else f"vs {against}"
        what = ", ".join(f"{k} {len(v) or ''}".strip() for k, v in evs) or "no change"
        packed = f" and {len(zips)} zips" if zips else ""
        line = f"{item_id} {h} [{pid}] scanned {len(sel.code)} code files{packed}, {len(findings)} findings ({tag}): {what}"
        python = [f for f in findings if (profile.key_of(f) or "").startswith(PYTHON_KEY)]
        if cfg.bundle_min <= 0 or not python:
            return line
        # The version's file list shows a zip or a PyInstaller app, not what is in it: what was laid
        # out from them joins it, by the hashes taken as it was written.
        files = files + [ManifestFile(p, size, sha1) for p, (size, sha1) in sorted(inner.items())]
        # The check reads only .pyc headers, python3XY.dll versions and the modules of a
        # PyInstaller base_library.zip from the download; it runs after the folder is gone.
        heads = read_heads(dest, [f.path for f in files if f.path.lower().endswith(".pyc")])
        versions = bundle.dll_versions(dest, [f.path for f in files])
        libraries = bundle.read_libraries(dest, [f.path for f in files])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    msg = check_bundle(cfg, store, row, files, lambda ps: {p: heads[p] for p in ps if p in heads}, now, until,
                       versions=versions, libraries=libraries)
    return f"{line}; bundle: {msg}"

def disclose(cfg, item_id, about_path):
    """What the mod's Steam description and About.xml description say about collecting or
    sending data (disclosure.check). A source that cannot be read is None, never an error."""
    try:
        # One short try: the check is advice, and a Steam outage must not stall the run.
        one = lambda url: steam.http_get(url, timeout=15, tries=1)  # noqa: E731
        text = steam.description(cfg.api_key, item_id, get=one) if cfg.api_key else None
    except Exception as e:  # noqa: BLE001 - the check is advice; the version's events go out regardless
        log(cfg, f"{item_id} Steam description not read: {e}")
        text = None
    try:
        about = disclosure.about_description(about_path.read_bytes()) if about_path and about_path.is_file() else None
    except Exception:  # noqa: BLE001 - an unreadable file is an unread source, as for Steam
        about = None
    return disclosure.check(text, about)


def fill_about(cfg, store, fetcher, row):
    """Read About.xml for a version finished before rim-sentinel read it: one manifest, one file."""
    item_id, h = row["id"], row["hcontent"]
    work = cfg.data / "work" / f"{item_id}_{h}_about"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        try:
            files = parse_manifest(fetcher.manifest(h, work))
        except LoginRefused:
            raise
        except FetchError as e:
            return f"{item_id} {h} About.xml not read: manifest: {e}"
        about_file = about_xml.find(files)
        if about_file is None:
            about = about_xml.empty("missing")
        elif about_file.size > about_xml.MAX_BYTES:
            about = about_xml.empty("too large")
        else:
            dest = work / "mod"
            try:
                fetcher.download(h, [about_file.path], dest, work)
            except LoginRefused:
                raise
            except FetchError as e:
                return f"{item_id} {h} About.xml not read: download: {e}"
            about = about_xml.parse((dest / about_file.path).read_bytes())
        store.set_about(item_id, h, about, about_file.sha1 if about_file else None)
        return f"{item_id} {h} About.xml read: {about.get('package_id') or about['about_parse']}"
    finally:
        shutil.rmtree(work, ignore_errors=True)


def check_bundle(cfg, store, row, files, headers, now, until=None, tries=0, versions=None, libraries=None):
    """Compare a version's bundled Python with upstream and alert on what is new since the item's
    last check. The version is recorded already, so a failure here only loses the check.

    `headers` returns the first 16 bytes of those .pyc files it can read. The check stops fetching
    at the run's end (`until`, epoch seconds) or after BUNDLE_MIN, whichever comes first. PyPI's
    release listings and python-build-standalone's checksum lists are fetched on every check, so
    what is not compared by then waits for a later run: a check that did not reach every archive
    it needed, or that raised an error, keeps its input under bundles/pending/, for retry_bundles
    to run it again, up to BUNDLE_TRIES checks in all. `versions` gives {path: "3.11.0"} for each
    python3XY.dll whose version resource was read, `libraries` the modules of each PyInstaller
    base_library.zip (bundle.read_libraries)."""
    read, versions, libraries = {}, versions or {}, libraries or {}
    try:
        return _check_bundle(cfg, store, row, files, headers, now, until, tries, read, versions, libraries)
    except Exception as e:  # noqa: BLE001 - a broken check must not cost the run
        msg = f"failed: {type(e).__name__}: {e}"
        try:
            return msg + keep_for_retry(cfg, store, row, files, read, tries, now, {"unchecked": [msg]}, versions,
                                        libraries)
        except Exception:  # noqa: BLE001
            return msg


def keep_for_retry(cfg, store, row, files, read, tries, now, info, versions=None, libraries=None):
    """Keep a check's input for retry_bundles, or drop it with an event once it has had its tries."""
    item_id, h = row["id"], row["hcontent"]
    pending = cfg.data / "bundles" / "pending" / f"{item_id}.json"
    if tries + 1 >= BUNDLE_TRIES:
        pending.unlink(missing_ok=True)
        detail = {"title": row["title"], "subs": row["subs"], "time_updated": row["time_updated"], "previous": None,
                  "samples": {}, **info, "kind": "bundle-unchecked", "keys": info["unchecked"]}
        store.event(now, item_id, h, "bundle-unchecked", detail, rules=profile.RULES,
                    summary=events.summary("bundle-unchecked", detail["keys"], None, detail), evidence=[])
        return f"; given up after {tries + 1} tries"
    pending.parent.mkdir(parents=True, exist_ok=True)
    keep = {k: row[k] for k in ("id", "hcontent", "title", "subs", "time_updated")}
    write_json(pending, {"row": keep, "tries": tries + 1, "files": [[f.path, f.size, f.sha1] for f in files],
                         "headers": {p: b.hex() for p, b in read.items()}, "versions": versions or {},
                         "libraries": libraries or {}})
    return "; a later run tries again"


def unchecked_parts(result):
    out = [f"{p['name']} {p['version']}: {p['status']}" for rt in result["runtimes"]
           for p in rt["packages"] if p["status"] != "checked"]
    out += [f"interpreter: {rt['interpreter']['status']}" for rt in result["runtimes"]
            if rt["interpreter"]["status"] != "checked"]
    out += [f"{bundle.LIBRARY}: {rt['library']['status']}" for rt in result["runtimes"]
            if rt.get("library", {}).get("status", "checked") != "checked"]
    return out


def bundle_summary(result):
    out = []
    for rt in result["runtimes"]:
        a, b, c, _ = bundle.counts(rt)
        text = f"{a} identical, {b} differ, {c} from no upstream archive"
        if n := len(rt["unaccounted"].get("runtime", [])):
            text += f", interpreter not compared: {n} of its files counted apart"
        bc = rt.get("bytecode")
        if bc and bc["asked"] > bc["read"]:
            text += f", {bc['asked'] - bc['read']} .pyc caches not read (left out by the size cap)"
        out.append(text)
    return "; ".join(out) or "no Python runtime in the manifest"


def _check_bundle(cfg, store, row, files, headers, now, until, tries, read, versions, libraries):
    item_id, h = row["id"], row["hcontent"]
    seconds = cfg.bundle_min * 60
    if until is not None:
        seconds = max(0.0, min(seconds, until - time.time()))

    def bytecode(paths):
        got = headers(paths)
        read.update(got)
        return got

    result = bundle.check(files, cache=cfg.data / "upstream", bytecode=bytecode, deadline=time.monotonic() + seconds,
                          versions=versions, libraries=libraries)
    folder = cfg.data / "bundles"
    (folder / "pending").mkdir(parents=True, exist_ok=True)
    out = folder / f"{item_id}_{h}.json"
    out.write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
    found = bundle.problems(result, bundle.manifest_index(files))
    complete = all(bundle.complete(rt) for rt in result["runtimes"])

    # The item's record holds the problems already alerted on, and `base`, the version whose
    # complete check they come from. An incomplete check withholds the files no archive put
    # there, so it only adds to the record; a complete one replaces it. The record is written
    # after the alert, so a failed alert is raised again by the next check.
    last_path = folder / f"{item_id}.last.json"
    try:
        last = json.loads(last_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        last = None
    if not isinstance(last, dict) or not isinstance(last.get("problems"), dict):
        last = None  # not a record this code wrote; the check replaces it
    seen = last["problems"] if last else {}
    base = last.get("base") if last else None
    new = {p: v for p, v in found.items() if seen.get(p, [None, None])[1] != v[1]}
    summary = bundle_summary(result)
    info = {"title": row["title"], "subs": row["subs"], "time_updated": row["time_updated"], "previous": base,
            "samples": {}, "unchecked": unchecked_parts(result)[:50], "result": str(out)}
    if new:
        detail = {**info, "kind": "bundle", "count": len(new),
                  "keys": [f"{what}: {p}" for p, (what, _) in sorted(new.items())][:50]}
        store.event(now, item_id, h, "bundle", detail, rules=profile.RULES,
                    summary=events.summary("bundle", detail["keys"], None, detail), evidence=[])
        raise_alert(cfg, item_id, h, detail, now)
    write_json(last_path, {"base": h, "problems": found} if complete else {"base": base, "problems": {**seen, **found}})

    if complete:
        (folder / "pending" / f"{item_id}.json").unlink(missing_ok=True)
    else:
        summary += ", upstream not all reached" + keep_for_retry(cfg, store, row, files, read, tries, now, info, versions,
                                                                 libraries)
    if new:
        summary += f"; {len(new)} new since the last check: alert"
    return summary


def retry_bundles(cfg, store, until):
    """Run again, oldest first, the bundle checks that did not reach every upstream archive, from
    their saved input: no Steam login and no download of the mod. Returns one line per check."""
    out = []
    if cfg.bundle_min <= 0:
        return out
    folder = cfg.data / "bundles" / "pending"
    paths = sorted(folder.glob("*.json"), key=lambda q: q.stat().st_mtime) if folder.is_dir() else []
    for path in paths:
        if time.time() >= until:
            break
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            row, tries = saved["row"], saved["tries"]
            files = [ManifestFile(*f) for f in saved["files"]]
            heads = {k: bytes.fromhex(v) for k, v in saved["headers"].items()}
            versions = {str(k): str(v) for k, v in saved.get("versions", {}).items()}
            libraries = saved.get("libraries") or {}
            if not isinstance(libraries, dict):
                raise TypeError("libraries")
        except (OSError, ValueError, KeyError, TypeError) as e:
            path.unlink(missing_ok=True)
            out.append(f"bundle retry: {path.name} dropped, not readable: {type(e).__name__}")
            continue
        msg = check_bundle(cfg, store, row, files, lambda ps, heads=heads: {p: heads[p] for p in ps if p in heads},
                           int(time.time()), until, tries, versions=versions, libraries=libraries)
        out.append(f"{row['id']} {row['hcontent']} bundle retry {tries}: {msg}")
    return out


def raise_alert(cfg, item_id, h, detail, now, evidence=None):
    """Write the alert where a person reads it, then hand it to ALERT_CMD if one is set.
    `evidence` (events.evidence) lists every hit behind the alert's keys."""
    folder = cfg.data / "alerts"
    folder.mkdir(parents=True, exist_ok=True)
    # A bundle alert can follow the version's own alert within the second, so it is named apart.
    tail = "-bundle" if detail.get("kind") == "bundle" else ""
    path = folder / f"{datetime.fromtimestamp(now, UTC).strftime('%Y%m%dT%H%M%SZ')}-{item_id}{tail}.md"
    if item_id == "selftest":
        text = ("# rim-sentinel alert: the scanner's self-test failed\n\nThe canary mod no longer trips "
                "every class it should, so no scan can be trusted. See run.log.\n")
    elif detail.get("kind") == "bundle":
        text = bundle_alert_text(item_id, h, detail)
    else:
        text = alert_text(cfg, item_id, h, detail, evidence)
    path.write_text(text, encoding="utf-8")
    if cfg.alert_cmd:
        try:
            subprocess.run(shlex.split(cfg.alert_cmd) + [str(path)], timeout=60, stdin=subprocess.DEVNULL,
                           capture_output=True, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            log(cfg, f"ALERT_CMD failed for {path.name}: {type(e).__name__}")
    return path


def alert_text(cfg, item_id, h, detail, evidence=None):
    lines = [
        f"# rim-sentinel alert: {detail['title']}",
        "",
        f"- Item: {LINK.format(item_id)} ({detail['subs']} subscribers)",
        f"- Version: {h}, uploaded {utc(detail['time_updated'])}",
        f"- Compared with: {detail['previous'] or 'nothing (first version seen)'}",
        "",
        "## Alert-tier capabilities this version gained",
        "",
    ]
    hits = {}
    for e in evidence or []:
        line = (e["what"] or "") + (f" @ {e['location']}" if e["location"] else "")
        line += (f" | {e['context'][:160]}" if e["context"] else "") + f" ({e['file']})"
        hits.setdefault(e["key"], []).append(line)
    held = detail.get("creator_files") or {}
    for k in detail["keys"]:
        lines.append(f"- `{k}`")
        for s in hits.get(k) or detail["samples"].get(k, []):
            lines.append(f"  - {s}")
        if k in held:
            lines.append(f"  - every file behind it is byte for byte in the creator's older item {', '.join(held[k])}")
    if cfg.bundle_min > 0 and any(k.startswith(PYTHON_KEY) for k in detail["keys"]):
        lines += ["", ("The bundled Python is compared with PyPI, python-build-standalone and python.org next. A second alert "
                  "follows for files that differ from upstream or that no upstream archive put there; run.log "
                  "has the result, with what could not be compared.")]
    lines.append("")
    return "\n".join(lines)


def bundle_alert_text(item_id, h, detail):
    lines = [
        f"# rim-sentinel alert: {detail['title']}: its bundled Python holds files upstream did not publish",
        "",
        f"- Item: {LINK.format(item_id)} ({detail['subs']} subscribers)",
        f"- Version: {h}, uploaded {utc(detail['time_updated'])}",
        f"- Compared with: the last complete check, of version {detail['previous']}" if detail["previous"]
        else "- Compared with: no earlier complete check of this item",
        "",
        f"## Files new since then ({detail['count']})",
        "",
    ]
    lines += [f"- {k}" for k in detail["keys"]]
    if detail["count"] > len(detail["keys"]):
        lines.append(f"- and {detail['count'] - len(detail['keys'])} more")
    if detail["unchecked"]:
        lines += ["", "## Not compared with upstream", "",
                  "Files of these may be among the ones above.", ""]
        lines += [f"- {u}" for u in detail["unchecked"]]
    lines += ["", f"Full result: {detail['result']}", ""]
    return "\n".join(lines)

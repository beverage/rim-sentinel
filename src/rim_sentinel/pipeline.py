"""One queued version from listing to verdict: fetch its code, scan it, compare it, record it.

A version is compared with the item's last finished version: from local state, or, when that has
none (a reboot clears /dev/shm), from the mods schema in Supabase. Code files are compared by a
digest of their paths and SHA-1s, so a version that changed no code file downloads nothing but
its About.xml, and that only when the About.xml itself changed.
"""

import hashlib
import json
import shlex
import shutil
import subprocess
import time
from datetime import UTC, datetime
from xml.sax.saxutils import escape

from . import about as about_xml
from . import profile
from .fetch import FetchError, LoginRefused, ScanError, parse_manifest, select
from .remote import RemoteError, previous_from_remote

LINK = "https://steamcommunity.com/sharedfiles/filedetails/?id={}"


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


def process(cfg, store, fetcher, scanner, row, now=None, remote=None):
    """Scan one queued version. Returns a one-line summary for the log."""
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

        sel = select(files, cfg.cap_bytes)
        code = {f.path: f.sha1 for f in sel.code}
        digest = code_digest(code)
        about_file = about_xml.find(files)
        meta = {
            "files": len(files), "code": len(code), "code_bytes": sum(f.size for f in sel.code),
            "inert": len(sel.inert), "inert_bytes": sum(f.size for f in sel.inert),
            "capped": [f.path for f in sel.capped][:50], "code_digest": digest,
            "about_sha1": about_file.sha1 if about_file else None,
        }

        # A rescan reads the code again even when it matches the last version's.
        code_same = prev is not None and prev["code_digest"] == digest and row["why"] != "rescan"
        about_same = (prev is not None and about_file is not None and prev.get("about") is not None
                      and prev.get("about_sha1") == about_file.sha1)
        about_big = about_file is not None and about_file.size > about_xml.MAX_BYTES
        fetch = [] if code_same else list(code)
        if about_file is not None and not about_same and not about_big:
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

        findings = []
        if code:
            if not has_about(dest):
                write_stub_about(dest, title)
            try:
                findings = scanner.scan(dest, work / "out")
            except ScanError as e:
                status = store.fail(item_id, h, f"scan: {e}", now)
                return f"{item_id} {h} scan failed ({status}): {e}"

        cur = profile.build(findings, profile.assemblies(code))
        d = profile.diff(prev["profile"] if prev else None, cur)
        evs = profile.events(d)
        meta["baseline"] = d["baseline"]
        if prev:
            meta["previous"] = prev["hcontent"]
        store.finish(item_id, h, "scanned", cur, code, meta, now)

        if evs:
            keep = [f for f in findings if f.get("Tier") in ("alert", "review") or f.get("Class") == "url"]
            out = cfg.data / "flagged" / item_id
            out.mkdir(parents=True, exist_ok=True)
            (out / f"{h}.jsonl").write_text("".join(json.dumps(f) + "\n" for f in keep), encoding="utf-8")
        for kind, keys in evs:
            detail = {"keys": keys, "samples": profile.samples(findings, keys) if kind != "new-assembly" else {},
                      "title": title, "subs": row["subs"], "previous": prev["hcontent"] if prev else None,
                      "time_updated": row["time_updated"]}
            store.event(now, item_id, h, kind, detail)
            if kind == "alert":
                raise_alert(cfg, item_id, h, detail, now)

        tag = "baseline" if d["baseline"] else f"vs {against}"
        what = ", ".join(f"{k} {len(v) or ''}".strip() for k, v in evs) or "no change"
        return f"{item_id} {h} [{pid}] scanned {len(code)} code files, {len(findings)} findings ({tag}): {what}"
    finally:
        shutil.rmtree(work, ignore_errors=True)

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


def raise_alert(cfg, item_id, h, detail, now):
    """Write the alert where a person reads it, then hand it to ALERT_CMD if one is set."""
    folder = cfg.data / "alerts"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{datetime.fromtimestamp(now, UTC).strftime('%Y%m%dT%H%M%SZ')}-{item_id}.md"
    if item_id == "selftest":
        text = ("# rim-sentinel alert: the scanner's self-test failed\n\nThe canary mod no longer trips "
                "every class it should, so no scan can be trusted. See run.log.\n")
    else:
        text = alert_text(cfg, item_id, h, detail)
    path.write_text(text, encoding="utf-8")
    if cfg.alert_cmd:
        try:
            subprocess.run(shlex.split(cfg.alert_cmd) + [str(path)], timeout=60, stdin=subprocess.DEVNULL,
                           capture_output=True, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            log(cfg, f"ALERT_CMD failed for {path.name}: {type(e).__name__}")
    return path


def alert_text(cfg, item_id, h, detail):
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
    for k in detail["keys"]:
        lines.append(f"- `{k}`")
        for s in detail["samples"].get(k, []):
            lines.append(f"  - {s}")
    lines += ["", "Raw findings: " + str(cfg.data / "flagged" / item_id / f"{h}.jsonl"), ""]
    return "\n".join(lines)

"""The daily digest: what was scanned on one UTC day and what any of it gained."""

import json
from datetime import UTC, datetime, timedelta

from .pipeline import BUNDLE_TRIES, LINK, utc

SECTIONS = [
    ("alert", "Alerts", "Alert-tier capabilities a version gained (or carried on first sight)."),
    ("first-code", "First assembly in an update", "The last version shipped no .dll or .exe; this one does."),
    ("gain", "Gained capabilities", ("Review-tier keys the last version of the item did not have, or the first "
     "version of an item published days before it carried.")),
    ("creator-files", "Files from the creator's own items", ("Keys a newly published item's first version "
     "would report as gains, where every file behind the key is byte for byte in an older item by the same Steam "
     "account: a split-off or a re-upload. Each key names the item; an alert key is listed here too and stays an "
     "alert.")),
    ("repost", "Another author's package ID or namespaces", ("A newly published item that shares its packageId or "
     "the namespaces its code defines with an older item by another Steam account: a repost, a continuation or a "
     "fork. Each key names the other item.")),
    ("new-host", "New URL hosts", ""),
    ("new-assembly", "New assembly names", ""),
    ("bundle", "Bundled Python", ("Files in a bundled Python that differ from upstream or that no upstream "
     "archive put there, new since the item's last check.")),
    ("bundle-unchecked", "Bundled Python not compared", (f"Bundle checks dropped after {BUNDLE_TRIES} tries without "
     "reaching every upstream archive; each lists what it could not compare.")),
]


def day_bounds(day):
    start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=UTC)
    return int(start.timestamp()), int((start + timedelta(days=1)).timestamp())


def build(store, day):
    lo, hi = day_bounds(day)
    db = store.db
    done = {r["status"]: r["n"] for r in db.execute(
        "SELECT status, COUNT(*) n FROM versions WHERE done>=? AND done<? GROUP BY status", (lo, hi))}
    queued_today = db.execute("SELECT COUNT(*) FROM versions WHERE queued>=? AND queued<?", (lo, hi)).fetchone()[0]
    baselines = db.execute(
        "SELECT COUNT(*) FROM versions WHERE done>=? AND done<? AND status='scanned' AND meta LIKE '%\"baseline\": true%'",
        (lo, hi)).fetchone()[0]
    waiting = db.execute("SELECT COUNT(*) FROM versions WHERE status='queued'").fetchone()[0]
    lines = [
        f"# rim-sentinel digest, {day} (UTC)",
        "",
        (f"Listed {queued_today} new versions. Scanned {done.get('scanned', 0)} "
         f"({baselines} first sight, nothing to compare with); {done.get('carried', 0)} changed no code file; "
         f"{done.get('failed', 0)} failed three times; {waiting} still queued."),
        "",
    ]
    evs = db.execute(
        "SELECT e.*, i.subs FROM events e LEFT JOIN items i USING(id) WHERE e.at>=? AND e.at<? ORDER BY i.subs DESC",
        (lo, hi)).fetchall()
    for kind, head, note in SECTIONS:
        rows = [e for e in evs if e["kind"] == kind]
        if not rows:
            continue
        lines += [f"## {head} ({len(rows)})", ""]
        if note:
            lines += [note, ""]
        for e in rows:
            d = json.loads(e["detail"])
            lines.append(f"- **{d['title']}** ({e['subs']} subscribers) {LINK.format(e['id'])}, "
                         f"version {e['hcontent']} of {utc(d['time_updated'])}, "
                         f"compared with {d['previous'] or 'nothing'}")
            for it in d.get("items") or []:
                lines.append(f"  - shares {it['files']} file{'s' if it['files'] != 1 else ''} with "
                             f"{it['title'] or 'untitled'} {LINK.format(it['id'])}")
            held = d.get("creator_files") or {}
            for k in d["keys"]:
                lines.append(f"  - `{k}`" + (f" (also in {', '.join(held[k])})" if k in held else ""))
                for s in d["samples"].get(k, [])[:2]:
                    lines.append(f"    - {s}")
        lines.append("")
    failed = db.execute(
        "SELECT v.id, v.hcontent, v.error, i.title FROM versions v JOIN items i USING(id)"
        " WHERE v.status='failed' AND v.done>=? AND v.done<?", (lo, hi)).fetchall()
    if failed:
        lines += [f"## Failed ({len(failed)})", ""]
        lines += [f"- {r['title']} {LINK.format(r['id'])} {r['hcontent']}: {(r['error'] or '')[:200]}" for r in failed]
        lines.append("")
    if not evs and not failed:
        lines += ["Nothing gained and nothing failed.", ""]
    return "\n".join(lines)


def write(cfg, store, day):
    folder = cfg.data / "reports"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{day}.md"
    path.write_text(build(store, day), encoding="utf-8")
    return path

"""Files a new mod shares, byte for byte, with another mod by the same Steam account.

An author who splits a mod in two (a frozen build for the last game version, say) or uploads it
again publishes the same files under a new item. Its first version then reports every review key
those files carry as a gain, as if the code were new. When each file behind a key has the same
SHA-1 as a file in one of the creator's older items, the key is not new code from that account,
and it is reported apart from the gains, naming the item it came from.

Only a fresh item's first version is checked (profile.FRESH_S), and only for the keys it would
report. A matched alert key stays an alert: the match only names where the file was before. The
older item's files come from local state when rim-sentinel has scanned it, and otherwise from its
current manifest on Steam (one login each, at most SIBLING_MAX items, most alike by title first).
A file inside a zip is never matched: the manifest lists the zip, not its entries.
"""

import re
from pathlib import PurePosixPath

from . import profile

# Steam's SHA-1 for an empty file.
EMPTY = "0" * 40
WORD = re.compile(r"\w+")


def norm(path):
    return str(PurePosixPath((path or "").replace("\\", "/")))


def words(title):
    return {w.lower() for w in WORD.findall(title or "")}


def likeness(a, b):
    """How alike two titles are: shared words over all words, 0 to 1."""
    wa, wb = words(a), words(b)
    return len(wa & wb) / len(wa | wb) if wa and wb else 0.0


def label(it):
    return f"{it.get('title') or 'untitled'} ({it['id']})"


def older_siblings(me, items):
    """The creator's other items published before `me`, most alike by title first, then most
    subscribed. me: {"id", "creator", "created", "title"}; items: steam.normalize records or
    rows of the same shape."""
    out = []
    for it in items:
        if str(it["id"]) == str(me["id"]) or not me.get("creator") or str(it.get("creator")) != str(me["creator"]):
            continue
        if me.get("created") and it.get("created") and it["created"] >= me["created"]:
            continue
        out.append(it)
    return sorted(out, key=lambda it: (-likeness(me.get("title"), it.get("title")), -(it.get("subs") or 0),
                                       str(it["id"])))


def wanted(keys, findings, mine):
    """{key: SHA-1s of the files behind it}, for each of `keys` whose every finding names a file
    the version's manifest lists with content. mine: {path: sha1}."""
    by_path = {norm(p): s for p, s in mine.items()}
    out, broken = {}, set()
    want = set(keys)
    for f in findings:
        k = profile.key_of(f)
        if k not in want:
            continue
        sha = by_path.get(norm(f.get("File")))
        if not sha or sha == EMPTY:
            broken.add(k)
            continue
        out.setdefault(k, set()).add(sha)
    return {k: v for k, v in out.items() if k not in broken}


def explain(need, theirs):
    """{key: sorted labels of the items holding every file behind it}. need: from wanted();
    theirs: {label: set of SHA-1s}. A key is explained when each of its files is in some item."""
    out = {}
    for k, shas in need.items():
        holders = set()
        for sha in shas:
            have = {lab for lab, s in theirs.items() if sha in s}
            if not have:
                break
            holders |= have
        else:
            out[k] = sorted(holders)
    return out


def matched_files(mine, shas):
    """How many of the version's files (with content) have one of `shas`."""
    return sum(1 for s in mine.values() if s and s != EMPTY and s in shas)

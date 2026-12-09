"""A version's capabilities as a set of keys, and what one version gained over the last.

Honest mods use the network, load assemblies and call native code, so a finding alone is
noise (the 2026-12-09 baseline put 97 of 438 mods in review). The signal is a change: an
update that reaches for something its last version did not.

Keys are coarse on purpose, so an ordinary update reads as no change:
  - calls by type, not member: `network|System.Net.Http.HttpClient`
  - P/Invoke by native module: `native|P/Invoke kernel32`
  - URLs by host: `url|example.com`
  - files by class, description and file name, without the version folder
Notes are left out except URL hosts. Each key carries the highest tier seen for it, so a
process call that gains a shell string moves from review to alert.
"""

import re
from pathlib import PurePosixPath

# The rule set keys come from (key_of here and the scanner's classes). Profiles made under
# different rule sets do not compare cleanly; change this when either changes.
RULES = "2026-12-09"
RANK = {"note": 0, "review": 1, "alert": 2}
FILE_CLASSES = {"disguised-binary", "native-binary", "script-file", "archive", "backup-binary"}
SUFFIX = re.compile(r" \((?:shell command in the same method|referenced, no call found)\)$")


def key_of(f):
    tier, cls = f.get("Tier"), f.get("Class")
    what = SUFFIX.sub("", f.get("What") or "")
    if cls == "url":
        return f"url|{what.lower()}"
    if tier == "note" or tier not in RANK:
        return None
    if cls == "long-base64":
        return "long-base64"
    if cls in FILE_CLASSES:
        name = PurePosixPath((f.get("File") or "").replace("\\", "/")).name.lower()
        return f"{cls}|{what}|{name}"
    if what.startswith("P/Invoke "):
        module = what[len("P/Invoke "):].split("!")[0].lower()
        module = module.removesuffix(".dll")
        return f"{cls}|P/Invoke {module}"
    if "::" in what:
        return f"{cls}|{what.split('::')[0]}"
    return f"{cls}|{what}"


def assemblies(paths):
    """File names of the .dll and .exe files a version ships, whatever folder they sit in."""
    out = set()
    for p in paths:
        name = PurePosixPath(p.replace("\\", "/")).name.lower()
        if name.endswith((".dll", ".exe")):
            out.add(name)
    return sorted(out)


def build(findings, asm):
    keys = {}
    for f in findings:
        k = key_of(f)
        if k is None:
            continue
        t = f["Tier"]
        if RANK[t] > RANK.get(keys.get(k), -1):
            keys[k] = t
    return {"keys": keys, "asm": sorted(asm)}


def diff(prev, cur):
    """What cur gained over prev. With no prev this is a baseline: only alerts count."""
    pk = prev["keys"] if prev else {}
    gained = {k: t for k, t in cur["keys"].items() if RANK[t] > RANK.get(pk.get(k), -1)}
    out = {
        "baseline": prev is None,
        "alert": sorted(k for k, t in gained.items() if t == "alert"),
        "review": [], "hosts": [], "first_code": False, "new_asm": [],
    }
    if prev is None:
        return out
    pa, ca = set(prev["asm"]), set(cur["asm"])
    out["review"] = sorted(k for k, t in gained.items() if t == "review")
    out["hosts"] = sorted(k[4:] for k in gained if k.startswith("url|"))
    out["first_code"] = not pa and bool(ca)
    out["new_asm"] = sorted(ca - pa) if pa else []
    return out


def events(d):
    """(kind, keys) pairs worth recording, most serious first."""
    out = []
    if d["alert"]:
        out.append(("alert", d["alert"]))
    if d["first_code"]:
        out.append(("first-code", []))
    if d["review"]:
        out.append(("gain", d["review"]))
    if d["hosts"]:
        out.append(("new-host", ["url|" + h for h in d["hosts"]]))
    if d["new_asm"]:
        out.append(("new-assembly", d["new_asm"]))
    return out


def samples(findings, keys, n=3):
    """Up to n findings behind each key: what, where, the strings beside it, which file."""
    want, out = set(keys), {}
    for f in findings:
        k = key_of(f)
        if k not in want or len(out.setdefault(k, [])) >= n:
            continue
        line = f.get("What") or ""
        if f.get("Where"):
            line += f" @ {f['Where']}"
        if f.get("Context"):
            line += f" | {f['Context'][:160]}"
        line += f" ({f.get('File')})"
        out[k].append(line)
    return out

"""A version's capabilities as a set of keys, and what one version gained over the last.

Honest mods use the network, load assemblies and call native code, so a finding alone is
noise (the 2026-12-09 baseline put 97 of 438 mods in review). The signal is a change: an
update that reaches for something its last version did not. A mod Steam published days ago
has no last version to change from, and a malicious one is often uploaded new, so the first
version of a fresh item reports its review keys as well.

Keys are coarse on purpose, so an ordinary update reads as no change:
  - calls by type, not member: `network|System.Net.Http.HttpClient`
  - P/Invoke by native module: `native|P/Invoke kernel32`
  - URLs by host: `url|example.com`
  - files by class, description and file name, without the version folder
  - in-process script hosts by engine: `script-host|PowerShell`
  - elevation and persistence by kind: `elevation|runas`, `persistence|scheduled task`
Notes are left out except URL hosts. Each key carries the highest tier seen for it, so a
process call that gains a shell string moves from review to alert.
"""

import re
from pathlib import PurePosixPath

# The rule set keys come from (key_of here and the scanner's classes); change this when either
# changes. A profile records the rule set it was made under, and one without a record was made
# under FIRST_RULES.
RULES = "2026-12-11b"
FIRST_RULES = "2026-12-09"
# Review-tier key classes and the rule set that introduced them. A profile made before a class
# existed could not hold its keys, so they are not counted as gained against it. Alert classes
# need no entry: an alert counts on first sight anyway, so one is reported against any profile
# that lacks it, and so is a key whose tier rose to alert (process calls, from 2026-12-09c).
# `archive` was note-only, for archives never opened, before 2026-12-10c.
SINCE = {"network-upload": "2026-12-09b", "file-upload": "2026-12-09b", "archive": "2026-12-10c",
         "identity-send": "2026-12-11a", "log-send": "2026-12-11a"}
RANK = {"note": 0, "review": 1, "alert": 2}
FILE_CLASSES = {"disguised-binary", "native-binary", "script-file", "archive", "backup-binary", "bundled-interpreter"}
# A first version is fresh when Steam published its item at most this long before the upload:
# new to the Workshop, not just new to rim-sentinel (an item it meets after a reboot, or one
# that had no update since the watch began).
FRESH_S = 7 * 86400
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
    # By what comes before the colon: the engine ("PowerShell: System.Management.Automation..."),
    # what was read about the player ("Steam ID: Steamworks.SteamUser::GetSteamID, sent by ...")
    # or the kind of reach ("scheduled task: schtasks").
    if cls in ("script-host", "identity-send", "log-send", "elevation", "persistence"):
        return f"{cls}|{what.split(':', 1)[0]}"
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
    keys, ns = {}, set()
    for f in findings:
        if f.get("Class") == "namespace" and f.get("What"):
            ns.add(f["What"])
            continue
        k = key_of(f)
        if k is None:
            continue
        t = f["Tier"]
        if RANK[t] > RANK.get(keys.get(k), -1):
            keys[k] = t
    return {"keys": keys, "asm": sorted(asm), "ns": sorted(ns), "rules": RULES}


def rules_of(prof):
    return prof.get("rules") or FIRST_RULES


def unseen_by(key, rules):
    """Whether a profile made under rules could not have held key."""
    return SINCE.get(key.split("|", 1)[0], "") > rules


def fresh(created, uploaded):
    """Whether a version uploaded at `uploaded` came within FRESH_S of its item's publication
    (both epoch seconds, either may be unknown)."""
    return bool(created and uploaded) and 0 <= uploaded - created <= FRESH_S


def diff(prev, cur, new_item=False):
    """What cur gained over prev. With no prev this is a baseline: only alerts count, and review
    keys too when the item is fresh (new_item)."""
    pk = prev["keys"] if prev else {}
    prules = rules_of(prev) if prev else RULES
    gained = {k: t for k, t in cur["keys"].items()
              if RANK[t] > RANK.get(pk.get(k), -1) and not unseen_by(k, prules)}
    out = {
        "baseline": prev is None,
        "alert": sorted(k for k, t in gained.items() if t == "alert"),
        "review": [], "hosts": [], "first_code": False, "new_asm": [],
    }
    if prev is None:
        if new_item:
            out["review"] = sorted(k for k, t in gained.items() if t == "review")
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

"""An event as the sentinel schema keeps it: a level, a plain-language summary, and evidence.

The summary is written for anyone: it says what a version can do in words, and names nothing
read out of the mod's code beyond what its own files are called and the web hosts it names.
The evidence is for the people who look into an alert: the findings behind the event's keys,
with the member, the method and the strings beside each. For a key at alert level that is every
hit (up to EVIDENCE_MAX); for any other, the first SAMPLES.
"""

import json
from pathlib import Path

from . import disclosure, profile

# Kinds a person is alerted on; every other kind is for review.
ALERT_KINDS = {"alert", "bundle"}
SAMPLES = 3
EVIDENCE_MAX = 200
CONTEXT_MAX = 500
# Fields of an event's local detail that go to Supabase. Titles, subscriber counts, samples and
# local paths stay here: titles and counts are the item's, samples are evidence.
SENT_DETAIL = ("count", "unchecked", "disclosure")

# What a key's class means, as a phrase that follows "it".
PHRASES = {
    "bundled-interpreter": "ships a program interpreter that can run code outside the game",
    "disguised-binary": "ships a program disguised as another kind of file",
    "elevation": "can ask for or act with administrator rights",
    "exfil-endpoint": "names a web address of a kind used to send data out",
    "mining": "contains cryptocurrency mining code",
    "persistence": "can make code run on its own outside the game",
    "process": "can start other programs",
    "script-host": "can run scripts inside the game",
    "secret-path": "refers to places where browsers and other programs keep logins",
    "secrets": "can read data Windows protects for the user, such as saved passwords",
    "unreadable": "ships an assembly the scanner could not read",
    "api-by-name": "looks up system functions by name while it runs",
    "archive": "ships archive files",
    "clipboard-read": "reads the clipboard",
    "compile": "compiles code while the game runs",
    "decrypt": "decrypts data",
    "embedded-assembly": "carries a program inside one of its files",
    "file-upload": "can upload files",
    "high-entropy-resource": "carries a block of data that looks encrypted",
    "identity-send": "reads who the player is and can send data, in code that calls both",
    "load-bytes": "loads code from memory instead of from a file",
    "load-file": "loads code from a file it chooses",
    "log-send": "reads the game log or saves and can send data, in code that calls both",
    "long-base64": "holds a long block of encoded text",
    "native": "calls native system code",
    "native-binary": "ships native program files",
    "network": "uses the network",
    "network-upload": "can send data over the network",
    "obfuscation": "has code made hard to read on purpose",
    "raw-ip": "names a server by its IP address",
    "registry": "reads or writes the Windows registry",
    "script-file": "ships script files",
    "shell-string": "holds a shell command",
    "suspicious-host": "names a web host of a kind often used for abuse",
    "url": "names web addresses",
}


# Classes whose keys name an engine or a kind after the bar, listed after the class's phrase.
KINDED = ("script-host", "elevation", "persistence")


def level(kind):
    return "alert" if kind in ALERT_KINDS else "review"


def key_class(key):
    return key.split("|", 1)[0]


def listing(names, n=5):
    names = list(names)
    head = ", ".join(names[:n])
    return head + (f" and {len(names) - n} more" if len(names) > n else "")


def joined(parts):
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def capability_phrases(keys):
    """One phrase per class among the keys, in the order the classes first appear."""
    out, kinds = {}, {}
    for k in keys:
        cls = key_class(k)
        if cls in KINDED and "|" in k:
            kinds.setdefault(cls, []).append(k.split("|", 1)[1])
        out.setdefault(cls, PHRASES.get(cls, f"has findings of the class {cls}"))
    for cls, names in kinds.items():
        out[cls] += f" ({', '.join(sorted(set(names)))})"
    return list(out.values())


def summary(kind, keys, previous, detail=None):
    """Plain sentences on what the event says about the version, and, for identity-send or
    log-send, what the mod's own text says about it."""
    out = _summary(kind, keys, previous, detail or {})
    told = (detail or {}).get("disclosure")
    return f"{out} {disclosure.sentence(told)}" if told else out


def _summary(kind, keys, previous, detail):
    this = "This update" if previous else "This version"
    if kind == "alert":
        return f"{this} can do something rim-sentinel alerts on: it {joined(capability_phrases(keys))}."
    if kind == "gain":
        lead = f"{this} gained capabilities to review" if previous else "This new mod's first version has capabilities to review"
        return f"{lead}: it {joined(capability_phrases(keys))}."
    if kind == "new-host":
        hosts = [k.split("|", 1)[1] if k.startswith("url|") else k for k in keys]
        return f"{this} names web hosts the last version did not: {listing(hosts)}."
    if kind == "new-assembly":
        return f"{this} ships program files the last version did not: {listing(keys)}."
    if kind == "first-code":
        return f"{this} is the first version of the mod to ship code."
    if kind == "creator-files":
        older = [str(it["id"]) for it in detail.get("items") or [] if it.get("id")]
        where = f"older mods by the same creator ({listing(older, 3)})" if older else "an older mod by the same creator"
        return (f"This new mod's first version has capabilities whose files are byte for byte in {where}: "
                f"it {joined(capability_phrases(keys))}.")
    if kind == "repost":
        others = sorted({k.split("|", 2)[2] for k in keys if k.count("|") >= 2})
        return ("This new mod shares a package id or a code namespace with an older mod by another author: "
                f"{listing(others, 3)}.")
    if kind == "bundle":
        n = detail.get("count") or len(keys)
        return f"The Python bundled with {this.lower()} holds {n} file{'s' if n != 1 else ''} no official release published."
    if kind == "bundle-unchecked":
        return f"rim-sentinel could not compare the Python bundled with {this.lower()} with official releases."
    return f"{this} raised a {kind} event."


def hit(key, f):
    return {"key": key, "tier": f.get("Tier"), "class": f.get("Class"), "what": f.get("What"),
            "location": f.get("Where"), "context": (f.get("Context") or "")[:CONTEXT_MAX] or None,
            "file": f.get("File")}


def evidence(findings, keys, tiers):
    """The findings behind `keys`: every hit for a key whose tier in `tiers` is alert (up to
    EVIDENCE_MAX), the first SAMPLES for any other. Keys that name no finding (assemblies,
    repost matches, bundle files) have none."""
    want = set(keys)
    out, seen = [], {}
    for f in findings:
        k = profile.key_of(f)
        if k not in want:
            continue
        cap = EVIDENCE_MAX if tiers.get(k) == "alert" else SAMPLES
        if seen.get(k, 0) >= cap:
            continue
        seen[k] = seen.get(k, 0) + 1
        out.append(hit(k, f))
    return out


def evidence_from_flagged(path, keys):
    """Evidence for an event raised before events kept their own, from the findings file it wrote
    under flagged/, or None when there is none."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    findings = []
    for line in lines:
        try:
            findings.append(json.loads(line))
        except ValueError:
            continue
    tiers = {}
    for f in findings:
        k = profile.key_of(f)
        if k is not None and profile.RANK.get(f.get("Tier"), -1) > profile.RANK.get(tiers.get(k), -1):
            tiers[k] = f["Tier"]
    return evidence(findings, keys, tiers)


def evidence_from_samples(samples, tier):
    """Evidence for an old event with no findings file: the sample lines it kept, as written,
    each at the event's level (`tier`)."""
    out = []
    for k, lines in sorted((samples or {}).items()):
        for line in lines[:SAMPLES]:
            out.append({"key": k, "tier": tier, "class": key_class(k), "what": line, "location": None,
                        "context": None, "file": None})
    return out

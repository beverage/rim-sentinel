"""A newly published mod that carries another author's package ID or namespaces.

A repost keeps its original's code, so it keeps the namespaces the original's types live in,
and often its packageId too. A malicious one is a known mod with a payload added, published
under a new account. Continuations and forks share them as well, so a match is a
review-level event, never an alert, and it names the other item.

Only a fresh item's first version is checked (profile.FRESH_S), against items with an
older publication date and another Steam account, among those rim-sentinel has scanned.
"""

# Namespaces mods ship inside libraries they bundle or merge, and the game's own: shared by
# honest mods, so they say nothing about where a mod's code came from. Matched on the first
# part of the name. From the 326 local mods' 1,354 namespaces (2026-12-10).
LIBRARY_ROOTS = {
    "AOT", "Brrainz", "CrossPromotionModule", "FxResources", "Harmony", "HarmonyLib", "HugsLib",
    "HugsLogPublisher", "Iced", "Ionic", "JetBrains", "LudeonTK", "LunarFramework", "Microsoft", "Mono",
    "MonoMod", "Newtonsoft", "RimWorld", "Steamworks", "System", "Unity", "UnityEditor", "UnityEngine",
    "Verse",
}
LIBRARY_NAMESPACES = {"Multiplayer.API"}
# A namespace found in this many other creators' items is a shared library the lists lack.
SHARED_BY = 3


def own_namespaces(namespaces):
    return sorted({n for n in namespaces or () if n.split(".")[0] not in LIBRARY_ROOTS
                   and n.split(".")[0].lower() != "iced" and n not in LIBRARY_NAMESPACES})


def matches(me, others):
    """Keys for what `me` shares with older items by other creators.

    me: {"id", "creator", "created", "package_id", "ns"}; others: {"id", "title", "creator",
    "created", "package_ids", "ns"}, one per item, each version's values merged. created is
    epoch seconds or None. Keys: "package|<packageId>|<title> (<id>)" and
    "namespace|<namespace>|<title> (<id>)", sorted.
    """
    mine = set(own_namespaces(me.get("ns")))
    pid = me.get("package_id")
    others = [o for o in others if str(o["id"]) != str(me["id"])]
    # Creators per namespace across every other item, the same creator's included: a namespace
    # many accounts ship is a library, whoever published this one.
    creators = {}
    for o in others:
        for n in mine & set(o.get("ns") or ()):
            creators.setdefault(n, set()).add(o.get("creator"))
    common = {n for n, cs in creators.items() if len(cs) >= SHARED_BY}
    keys = set()
    for o in others:
        if not me.get("creator") or not o.get("creator") or o["creator"] == me["creator"]:
            continue
        if me.get("created") and o.get("created") and o["created"] >= me["created"]:
            continue
        label = f"{o.get('title') or 'untitled'} ({o['id']})"
        if pid and pid in (o.get("package_ids") or ()):
            keys.add(f"package|{pid}|{label}")
        for n in (mine - common) & set(o.get("ns") or ()):
            keys.add(f"namespace|{n}|{label}")
    return sorted(keys)


def merge(rows):
    """Fold version rows {"id", "title", "creator", "created", "package_id", "ns"} into one entry
    per item for matches()."""
    out = {}
    for r in rows:
        o = out.setdefault(str(r["id"]), {"id": str(r["id"]), "title": r.get("title"), "creator": r.get("creator"),
                                         "created": r.get("created"), "package_ids": set(), "ns": set()})
        if r.get("package_id"):
            o["package_ids"].add(r["package_id"])
        o["ns"].update(r.get("ns") or ())
    return list(out.values())

"""Whether a mod's own text tells the player it collects or sends data about them.

Read for a version that gains identity-send or log-send: its Steam description and the
description in its About.xml, the two places a player can read before running the mod. A mod
that reads who the player is and sends data, and says nothing about it in either, is worth a
full read first. A mention proves nothing either way: the text can be wrong or incomplete,
and these patterns are words, not meaning.
"""

import re
import xml.etree.ElementTree as ET

# The keys a disclosure check is made for.
KEYS = ("identity-send|", "log-send|")
MAX_TEXT = 200_000
SNIPPET = 80

_W = r"[^.!?\n]{0,40}"  # the rest of a clause, kept short
PATTERNS = [
    ("telemetry", rf"\btelemetr(?:y|ic)\b"),
    ("analytics", rf"\banalytics?\b"),
    ("usage data", rf"\b(?:usage|anonymous|anonymi[sz]ed)\s+(?:data|stat(?:s|istics)|info(?:rmation)?|reports?)\b"),
    # Whose data it is, so lore such as "collects data from ancient cores" does not count.
    ("data collection", rf"\bcollect(?:s|ed|ing|ion)?\b[^.!?\n]{{0,30}}\b(?:your|players?|users?|anonymous|personal|no|any)\b"
                        rf"[^.!?\n]{{0,20}}\b(?:data|info(?:rmation)?|stat(?:s|istics)|logs?|ids?)\b|\bdata\s+collection\b"),
    ("privacy", rf"\bprivacy\b|\bgdpr\b|\bpersonal\s+(?:data|information|info)\b"),
    ("opt in or out", rf"\bopt(?:s|ed|ing)?[- ]?(?:in|out)(?:to)?\b"),
    ("Steam ID", rf"\bsteam\s?id(?:64)?s?\b"),
    ("uploads", rf"\bupload(?:s|ed|ing)?\b{_W}\b(?:logs?|saves?|data|reports?|stat(?:s|istics))\b"
                rf"|\b(?:logs?|saves?|data|reports?)\b{_W}\buploads?(?:ed)?\b"
                rf"|\blogs?\s+(?:publish|upload|shar)\w*"),
    # Sent to someone outside the game, so "sends data to the comms console" does not count.
    ("sends data", rf"\bsen(?:d|ds|ding|t)\b{_W}\b(?:data|logs?|stat(?:s|istics)|info(?:rmation)?|reports?)\b"
                   rf"[^.!?\n]{{0,30}}\bto\s+(?:us|me|my|our|the\s+(?:developer|dev|author|server)|a\s+server)\b"
                   rf"|\bsen(?:d|ds|ding|t)\b[^.!?\n]{{0,15}}\byour\b[^.!?\n]{{0,20}}\b(?:data|logs?|stat(?:s|istics)|info(?:rmation)?|reports?)\b"),
    ("heartbeat", rf"\bheartbeat\b"),
]
_COMPILED = [(label, re.compile(p, re.IGNORECASE)) for label, p in PATTERNS]
# A negation in the match or just before it in the same clause: "no telemetry", "we collect no data".
_NEGATION = re.compile(r"\b(?:no|not|never|nothing|none|zero|without)\b|n['\u2019]t\b", re.IGNORECASE)
_BEFORE = 25
_MARKUP = re.compile(r"\[/?[a-z0-9*]+(?:=[^\]]{0,300})?\]|<[^>]{0,300}>|https?://\S+", re.IGNORECASE)


def wanted(keys):
    """Whether any of an event's keys calls for the check."""
    return any(k.startswith(KEYS) for k in keys)


def plain(text):
    """The text without BBCode, XML tags or web addresses, so a link's path is not read as words."""
    return re.sub(r"[ \t]+", " ", _MARKUP.sub(" ", (text or "")[:MAX_TEXT]))


def mentions(text):
    """Each topic the text mentions, once, with the words around its first mention, and whether
    that mention denies it ("no telemetry"). A topic mentioned both ways counts as mentioned."""
    text = plain(text)
    out = []
    for label, rx in _COMPILED:
        first = None
        for m in rx.finditer(text):
            lead = re.split(r"[.!?\n,;:]", text[max(0, m.start() - _BEFORE):m.start()])[-1]
            denied = bool(_NEGATION.search(lead + " " + m.group(0)))
            if first is None:
                first = (m, denied)
            if not denied:
                first = (m, False)
                break
        if first:
            m, denied = first
            a, b = max(0, m.start() - 20), min(len(text), m.end() + 20)
            out.append({"term": label, "text": " ".join(text[a:b].split())[:SNIPPET], "denied": denied})
    return out


def about_description(data):
    """The <description> of an About.xml, or "" when it has none. None when it cannot be read."""
    if data is None:
        return None
    text = data[:1_000_000].decode("utf-8-sig", errors="replace")
    try:
        root = ET.fromstring(text.strip())
        for c in root:
            if isinstance(c.tag, str) and c.tag.lower() == "description":
                return "".join(c.itertext())
        return ""
    except ET.ParseError:
        m = re.search(r"<description\b[^>]*>(.*?)</description\s*>", text, re.IGNORECASE | re.DOTALL)
        return m.group(1) if m else ""


def english(text):
    """Whether most of the text's letters are Latin ones. The patterns are English, so a text in
    another script is not checked rather than reported as silent."""
    letters = [c for c in plain(text) if c.isalpha()]
    return not letters or sum(c.isascii() for c in letters) >= len(letters) / 2


def check(steam_text, about_text):
    """What each source mentions: a list, empty when it mentions nothing; None when it could not
    be read, and "not English" when it is in a script the patterns do not read."""
    def one(text):
        if text is None:
            return None
        return mentions(text) if english(text) else FOREIGN
    return {"steam": one(steam_text), "about": one(about_text)}


FOREIGN = "not English"


def sentence(result):
    """One plain sentence on what the mod's text says, for an event's summary."""
    names = {"steam": "Steam description", "about": "About.xml description"}
    said, silent, unread, foreign = [], [], [], []
    for src in ("steam", "about"):
        got = result.get(src)
        if got is None:
            unread.append(names[src])
        elif got == FOREIGN:
            foreign.append(names[src])
        elif got:
            told = [m["term"] for m in got if not m.get("denied")]
            denied = [m["term"] for m in got if m.get("denied")]
            verbs = ([f"mentions {', '.join(told)}"] if told else []) + ([f"denies {', '.join(denied)}"] if denied else [])
            said.append(f"its {names[src]} {' and '.join(verbs)}")
        else:
            silent.append(names[src])
    parts = []
    if said:
        parts += said + [f"its {s} does not" for s in silent]
    elif len(silent) == 2:
        parts.append(f"neither its {silent[0]} nor its {silent[1]} mentions collecting or sending data")
    elif silent:
        parts.append(f"its {silent[0]} does not mention collecting or sending data")
    if foreign:
        parts.append(f"the {' and the '.join(foreign)} {'is' if len(foreign) == 1 else 'are'} not in English, "
                     "so not checked")
    if unread:
        parts.append(f"the {' and the '.join(unread)} could not be read")
    out = "; ".join(parts)
    return out[0].upper() + out[1:] + "."

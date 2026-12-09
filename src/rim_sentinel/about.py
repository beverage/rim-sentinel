"""What a version's About/About.xml says: packageId, name, author, game versions, dependencies.

The file is the uploader's text, so it is read defensively: a size cap, a BOM stripped, and a
regular-expression fallback for files XML refuses (a bare `&` in a description is common). The
game itself is lenient the same way, so a file this falls back on still loads in RimWorld.
"""

import re
import xml.etree.ElementTree as ET

MAX_BYTES = 1_000_000
ABOUT = "about/about.xml"


def find(files):
    """The root About/About.xml in a manifest's files, or None. The game matches it without case."""
    for f in files:
        if f.path.lower() == ABOUT:
            return f
    return None


def empty(parse="missing"):
    return {
        "package_id": None, "package_id_raw": None, "name": None, "author": None,
        "supported_versions": [], "dependencies": [], "load_after": [], "load_before": [], "url": None,
        "about_parse": parse,
    }


def _child(el, name):
    name = name.lower()
    for c in el:
        if isinstance(c.tag, str) and c.tag.lower() == name:
            return c
    return None


def _text(el):
    return (el.text or "").strip() if el is not None else ""


def _items(el):
    if el is None:
        return []
    return [_text(li) for li in el if isinstance(li.tag, str) and li.tag.lower() == "li" and _text(li)]


def _by_version(root, name):
    """Entries of <name> plus every <nameByVersion><v1.x> list, in order, without repeats."""
    out = list(_items(_child(root, name)))
    byv = _child(root, name + "ByVersion")
    if byv is not None:
        for v in byv:
            out += _items(v)
    return out


def _deps(root):
    out = []
    lists = [_child(root, "modDependencies")]
    byv = _child(root, "modDependenciesByVersion")
    if byv is not None:
        lists += list(byv)
    for lst in lists:
        if lst is None:
            continue
        for li in lst:
            pid = _text(_child(li, "packageId"))
            if pid:
                out.append(pid)
    return out


def _unique_lower(values):
    seen, out = set(), []
    for v in values:
        k = v.strip().lower()
        if k and k not in seen:
            seen.add(k)
            out.append(k)
    return out


def parse(data):
    if data is None:
        return empty()
    if len(data) > MAX_BYTES:
        return empty("too large")
    text = data.decode("utf-8-sig", errors="replace").strip()
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return _fallback(text)
    out = empty("ok")
    pid = _text(_child(root, "packageId"))
    out["package_id_raw"] = pid or None
    out["package_id"] = pid.lower() or None
    out["name"] = _text(_child(root, "name")) or None
    author = _text(_child(root, "author"))
    if not author:
        author = ", ".join(_items(_child(root, "authors")))
    out["author"] = author or None
    out["supported_versions"] = _items(_child(root, "supportedVersions"))
    out["dependencies"] = _unique_lower(_deps(root))
    out["load_after"] = _unique_lower(_by_version(root, "loadAfter"))
    out["load_before"] = _unique_lower(_by_version(root, "loadBefore"))
    out["url"] = _text(_child(root, "url")) or None
    return out


def _fallback(text):
    """A file XML refuses: take the top-level fields by pattern, after cutting the lists that
    hold other mods' packageIds."""
    out = empty("fallback")
    flags = re.IGNORECASE | re.DOTALL
    own = re.sub(r"<(modDependencies|loadAfter|loadBefore|incompatibleWith)\w*>.*?</\1\w*>", "", text, flags=flags)

    def first(tag, src=own):
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", src, flags)
        return m.group(1).strip() if m and "<" not in m.group(1) else ""

    pid = first("packageId")
    out["package_id_raw"] = pid or None
    out["package_id"] = pid.lower() or None
    out["name"] = first("name") or None
    out["author"] = first("author") or None
    out["url"] = first("url") or None
    sv = re.search(r"<supportedVersions>(.*?)</supportedVersions>", text, flags)
    if sv:
        out["supported_versions"] = [x.strip() for x in re.findall(r"<li>(.*?)</li>", sv.group(1), flags) if x.strip()]
    deps = re.search(r"<modDependencies>(.*?)</modDependencies>", text, flags)
    if deps:
        out["dependencies"] = _unique_lower(re.findall(r"<packageId>\s*(.*?)\s*</packageId>", deps.group(1), flags))
    return out

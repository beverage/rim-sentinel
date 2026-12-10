"""PyInstaller apps: the archive PyInstaller appends to its bootloader, read without running it.

A PyInstaller app is a native program (an .exe on Windows, a plain binary elsewhere) with a
CArchive appended. The archive holds the app's own scripts as zlib-compressed marshal code, the
PYZ archive of every Python module the app imports, and, in a one-file build, the interpreter and
its libraries. To a scan that reads files by name and assemblies by metadata, all of that is one
native binary. archives.py lays these entries out the way it lays out a zip's, so the scanner names
the interpreter and reads the strings in the code.

The formats, as PyInstaller's own readers take them (PyInstaller/archive/readers.py and
PyInstaller/loader/pyimod01_archive.py, 4.x to 6.x):

- The cookie ends the archive: MAGIC, the archive's length, the offset and length of its table of
  contents, the Python version (311) and the Python library's name. A signature appended after
  the archive moves it from the file's end, so it is looked for from the end.
- Each table entry: its own length, the data's offset, the stored and the unpacked size, whether
  the data is zlib-compressed, a type code and a name.
- A PYZ starts b"PYZ\\0", the Python magic and the offset of a marshalled table of
  (name, (type, offset, length)), as a list or a dict. Each member is zlib-compressed.

Only those tables are read as marshal data, by read_marshal below, which knows strings, integers,
tuples, lists and dicts and refuses anything else. Code objects are never unmarshalled: what the
scan reads of them is their bytes, where their string constants sit as plain text.
"""

import struct
import zlib
from dataclasses import dataclass

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE = struct.Struct("!8sIIii64s")
ENTRY = struct.Struct("!IIIIBc")
MAX_ENTRIES = 100_000
MAX_UNPACK = 512 << 20   # most one entry may unpack to, whatever its header states
CODE = {"s", "m", "M"}   # a script, a module, a package: marshal code
PYZ = {"z"}             # "Z", a plain zipfile in old versions, is laid out as data
SKIPPED = {"o", "n"}     # a runtime option (all name), a symlink (its data is a path)
# PyInstaller before 6.0 could encrypt the PYZ with --key; the key travels as this module.
CRYPTO_KEY = "pyimod00_crypto_key"
PYZ_DATA = 2             # a PYZ member that is a data file, not code (PyInstaller 6)


class FrozenError(Exception):
    pass


@dataclass
class Entry:
    name: str
    kind: str            # PyInstaller's type code
    data: bytes | None   # unpacked; None when it would not unpack
    error: str | None = None


def find(data):
    """The offset of the archive's cookie, or -1 if data holds no PyInstaller archive."""
    pos = data.rfind(MAGIC)
    while pos >= 0:
        if pos + COOKIE.size <= len(data):
            _, length, toc, toc_len, _, _ = COOKIE.unpack_from(data, pos)
            start = pos + COOKIE.size - length
            if 0 <= start and toc >= 0 and toc_len >= 0 and start + toc + toc_len <= pos:
                return pos
        pos = data.rfind(MAGIC, 0, pos)
    return -1


def python_library(data, pos):
    """The Python library the cookie names, such as python311.dll."""
    return COOKIE.unpack_from(data, pos)[5].split(b"\0", 1)[0].decode("utf-8", "replace")


def entries(data, pos):
    """The archive's entries, unpacked. A damaged entry comes back with data None and its error."""
    _, length, toc, toc_len, _, _ = COOKIE.unpack_from(data, pos)
    start = pos + COOKIE.size - length
    p, end, out = start + toc, start + toc + toc_len, []
    while p + ENTRY.size <= end:
        size, off, stored, unpacked, compressed, kind = ENTRY.unpack_from(data, p)
        if size < ENTRY.size or len(out) >= MAX_ENTRIES:
            raise FrozenError("table of contents damaged")
        name = data[p + ENTRY.size:p + size].split(b"\0", 1)[0].decode("utf-8", "replace")
        p += size
        blob = data[start + off:start + off + stored]
        e = Entry(name, kind.decode("latin-1"), blob)
        if start + off + stored > pos:
            e.data, e.error = None, "data past the archive's end"
        elif compressed:
            e.data, e.error = inflate(blob, min(unpacked, MAX_UNPACK))
        out.append(e)
    return out


def pyz_magics(data, pos):
    """{name: the Python magic number} for each PYZ entry of the archive: the members are marshal
    code with no .pyc header, and this is the one place the Python that compiled them is named."""
    _, length, toc, toc_len, _, _ = COOKIE.unpack_from(data, pos)
    start = pos + COOKIE.size - length
    p, end, out = start + toc, start + toc + toc_len, {}
    while p + ENTRY.size <= end:
        size, off, stored, _, compressed, kind = ENTRY.unpack_from(data, p)
        if size < ENTRY.size:
            raise FrozenError("table of contents damaged")
        name = data[p + ENTRY.size:p + size].split(b"\0", 1)[0].decode("utf-8", "replace")
        p += size
        if kind.decode("latin-1") not in PYZ or start + off + stored > pos:
            continue
        head = data[start + off:start + off + min(stored, 64)]
        if compressed:
            try:
                head = zlib.decompressobj().decompress(data[start + off:start + off + stored], 8)
            except zlib.error:
                continue
        if head[:4] == b"PYZ\0" and len(head) >= 8:
            out[name] = int.from_bytes(head[4:6], "little")
    return out


def inflate(blob, limit):
    """(bytes, None), or (None, why) for data that is not zlib or unpacks past `limit`."""
    try:
        z = zlib.decompressobj()
        data = z.decompress(blob, limit + 1)
    except zlib.error as e:
        return None, f"not zlib data ({e})"
    if len(data) > limit or not z.eof:
        return None, "unpacks to more than its stated size, or is cut short"
    return data, None


def pyz_members(blob):
    """[(name, type, data or None, error)] for a PYZ archive's members."""
    if blob[:4] != b"PYZ\0" or len(blob) < 12:
        raise FrozenError("not a PYZ archive")
    toc_at = struct.unpack_from("!i", blob, 8)[0]
    if not 12 <= toc_at < len(blob):
        raise FrozenError("PYZ table of contents out of range")
    toc = read_marshal(blob, toc_at)
    items = toc.items() if isinstance(toc, dict) else toc
    out = []
    for item in items:
        try:
            name, (kind, off, size) = item
        except (TypeError, ValueError):
            raise FrozenError("PYZ table of contents damaged") from None
        if not (isinstance(name, str) and all(isinstance(x, int) for x in (kind, off, size))):
            raise FrozenError("PYZ table of contents damaged")
        if not (0 <= off and 0 <= size and off + size <= len(blob)):
            out.append((name, kind, None, "data out of range"))
            continue
        data, err = inflate(blob[off:off + size], MAX_UNPACK)
        out.append((name, kind, data, err))
    return out


def read_marshal(data, pos):
    """The marshalled value at data[pos:], for the few types a PyInstaller table holds: strings,
    integers, None, booleans, tuples, lists, dicts and back-references. Anything else is refused,
    so no code object or other complex value is ever made from a stranger's bytes."""
    refs, budget = [], [1_000_000]

    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data):
            raise FrozenError("marshal data cut short")
        b = data[pos:pos + n]
        pos += n
        return b

    def i32():
        return struct.unpack("<i", take(4))[0]

    def value(depth=0):
        budget[0] -= 1
        if budget[0] < 0 or depth > 50:
            raise FrozenError("marshal data too large")
        code = take(1)[0]
        flag, t = code & 0x80, chr(code & 0x7F)
        slot = None
        if flag and t not in "r":
            slot = len(refs)
            refs.append(None)
        if t == "N":
            v = None
        elif t in "TF":
            v = t == "T"
        elif t == "i":
            v = i32()
        elif t == "l":
            n = i32()
            digits = [struct.unpack("<H", take(2))[0] for _ in range(abs(n))]
            v = sum(d << (15 * k) for k, d in enumerate(digits)) * (-1 if n < 0 else 1)
        elif t in "zZ":
            v = take(take(1)[0]).decode("latin-1")
        elif t in "aA":
            v = take(i32()).decode("latin-1")
        elif t in "ut":
            v = take(i32()).decode("utf-8", "surrogatepass")
        elif t == "r":
            k = i32()
            if not 0 <= k < len(refs) or refs[k] is None:
                raise FrozenError("marshal back-reference out of range")
            return refs[k]
        elif t in ")([":
            n = take(1)[0] if t == ")" else i32()
            if n < 0 or n > len(data):
                raise FrozenError("marshal sequence length out of range")
            items = [value(depth + 1) for _ in range(n)]
            v = items if t == "[" else tuple(items)
        elif t == "{":
            v = {}
            while data[pos:pos + 1] != b"0":
                k = value(depth + 1)
                v[k] = value(depth + 1)
            take(1)
        else:
            raise FrozenError(f"marshal type {t!r} is not one a table holds")
        if slot is not None:
            refs[slot] = v
        return v

    return value()


def pack(entries, pylib="python311.dll", head=b"MZ" + bytes(62), magic=bytes(4)):
    """A program with a PyInstaller archive appended, for tests and the canary: `entries` are
    (name, type code, data); PYZ entries take a dict of {module: data} as their data, and carry
    the Python magic `magic`."""
    body, toc = bytearray(), bytearray()
    for name, kind, data in entries:
        if kind in PYZ:
            data = pack_pyz(data, magic)
        stored = zlib.compress(data) if kind not in PYZ else data
        raw = name.encode() + b"\0"
        raw += b"\0" * (-(ENTRY.size + len(raw)) % 16)
        toc += ENTRY.pack(ENTRY.size + len(raw), len(body), len(stored), len(data), kind not in PYZ,
                          kind.encode()) + raw
        body += stored
    archive = bytes(body + toc)
    cookie = COOKIE.pack(MAGIC, len(archive) + COOKIE.size, len(body), len(toc), 311, pylib.encode())
    return head + archive + cookie


def pack_pyz(members, magic=bytes(4)):
    import marshal
    body, toc = bytearray(), []
    for name, data in members.items():
        stored = zlib.compress(data)
        toc.append((name, (0, 12 + len(body), len(stored))))
        body += stored
    return b"PYZ\0" + magic + struct.pack("!i", 12 + len(body)) + bytes(body) + marshal.dumps(toc)

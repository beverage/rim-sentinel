"""Zip archives a version ships, opened so the scanner reads their entries as if the mod had
shipped them unzipped.

A mod can carry an interpreter or a program inside a zip, where a scan of loose files never
looks. Each .zip the version ships, up to ARCHIVE_MB, is downloaded with its code (fetch.select).
The zip is moved out to a scratch folder, and each entry that would be fetched if it sat loose
(not skipped by extension or folder) is written in its place, under a folder named after it:
`Hosting/Host.zip` becomes the folder `Hosting/Host.zip/`, holding `_engine/python311.dll`.
Inside an archive the pieces 1.7's uploader bakes art and sound into are skipped too. A zip
inside a zip is opened the same way, MAX_DEPTH deep.

Nothing is run. Entry names are cleaned first, so nothing is written outside the archive's
folder. A path that is taken already (a zip may repeat a name) goes under a numbered folder
beside the archive's, keeping its name: `Hosting/Host.zip.~0/1/_engine/python311.dll`. Entries
are copied in chunks, assemblies first and smallest first as loose files are, and the bytes a
version's zips write stop at a budget, counted as read whatever sizes the headers claim. An
entry past the budget, by its header's size or by what was read, is written as its first HEAD
bytes, so the scan still sees its name and what kind of file it is (an entry whose header
overstates its size is read only that far).

Places code could sit unread become `archive` findings. Alerts, since an honest mod has no
reason for them: an encrypted entry, an entry compressed with a method this Python cannot read
(zstd before 3.14), a zip nested deeper than MAX_DEPTH, more than MAX_FILES entries to write.
For review: an entry whose path climbs out of the archive, a file that is not a readable zip,
an entry past the budget, a damaged entry (kept as far as it read), an entry that could not be
written.

7z, rar and tar archives are not opened, so this widens what the scan reads rather than closing
a door: code a mod unpacks at run time still needs a loader in an assembly, which the scan sees.

A PyInstaller app is opened the same way (frozen.py), loose or from a zip: a program whose
PyInstaller archive is found is kept, and its entries are written beside it, under a folder named
after it: `Host.exe` gains `Host.exe.pyinstaller/`, holding `python311.dll` in a one-file build,
`main.pyc` for its entry script and `PYZ.pyz/launcher.pyc` for each module it imports. Code
entries are written as the marshal data they are, without a .pyc header, so the scanner reads
their strings; nothing unmarshals them. An encrypted PYZ is an alert; a damaged entry is for
review.

Each entry written whole is hashed as it is written (`inner`), so the bundle check can compare a
Python that sits in a zip or a PyInstaller app as it does a loose one. A zip or PYZ that was
opened stands in that list as itself, not as its entries.
"""

import hashlib
import io
import shutil
import zipfile
from pathlib import PurePosixPath

from . import frozen
from .fetch import ARCHIVE, INERT, ManifestFile, ext_of, rank, skipped_dir

MAX_DEPTH = 3
MAX_FILES = 20000  # entries written from one version's zips
HEAD = 4096        # bytes kept of an entry past the budget
NAMED = 20         # entries past the budget named one by one; the rest are counted
CHUNK = 1 << 20
# 1.7's uploader bakes art and sound into Assets.zip as `.dds.split` pieces, listed in a
# bake.manifest and a textures.info.
BAKED = {".split", ".manifest", ".info"}
# Files that may be a PyInstaller app: Windows programs, and binaries with no extension elsewhere.
FROZEN_EXT = {".exe", ""}
MAX_FROZEN = 512 << 20  # a larger program is not read for an archive


def finding(what, path, context=None, tier="review"):
    return {"Tier": tier, "Class": "archive", "What": what, "Where": None, "Context": context, "File": path}


def left_out(capped):
    """Findings for the zips select() left out, by ARCHIVE_MB or by the version's cap."""
    return [finding("zip past the size limit, not opened", f.path, f"{f.size} bytes")
            for f in capped if ext_of(f.path) in ARCHIVE]


def clean(name):
    """An entry name as a relative path that stays inside the archive's folder, and whether the
    name tried to leave it."""
    parts = name.replace("\\", "/").split("/")
    drive = len(parts[0]) == 2 and parts[0][1] == ":"
    climbed = ".." in parts or parts[0] == "" or drive
    keep = [p for p in parts[1 if drive else 0:] if p not in ("", ".", "..")]
    return "/".join(keep), climbed


def wanted(rel):
    """Whether an entry would be fetched if it sat loose in the mod, or is a zip to open."""
    if skipped_dir(rel):
        return False
    ext = ext_of(rel)
    return ext in ARCHIVE or (ext not in INERT and ext not in BAKED)


class Writer:
    """Opens new files for one archive's entries under `out`. A path that is taken, or that
    cannot be made, goes to a fresh numbered folder in a spill folder beside `out`, which this
    writer makes, so no entry can block it."""

    def __init__(self, out):
        self.out, self.spill, self.n = out, None, 0

    def _spill(self):
        if self.spill is None:
            k = 0
            while self.out.with_name(f"{self.out.name}.~{k}").exists():
                k += 1
            self.spill = self.out.with_name(f"{self.out.name}.~{k}")
            self.spill.mkdir(parents=True)
        return self.spill

    def open(self, rel):
        """A new file for the entry, and its path."""
        for place in ("out", "spill", "spill-name"):
            if place == "out":
                target = self.out / rel
            elif place == "spill":
                folder = self._spill() / str(self.n)
                self.n += 1
                target = folder / rel
            else:
                target = folder / PurePosixPath(rel).name
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                return open(target, "xb"), target
            except OSError:
                continue
        raise OSError(f"no place to write {rel}")


def copy(src, dst, limit, digest=None):
    """Copy src to dst, at most limit bytes. Returns (bytes written, whether src ended). The first
    read is HEAD bytes: zipfile checks an entry's CRC as it reaches the end, so a damaged entry
    read in one go would leave nothing, where this leaves its head. `digest` is fed what is
    written."""
    n = 0
    while True:
        chunk = src.read(min(HEAD if n == 0 else CHUNK, limit - n + 1))
        if not chunk:
            return n, True
        if n + len(chunk) > limit:
            dst.write(chunk[:limit - n])
            return limit, False
        dst.write(chunk)
        if digest:
            digest.update(chunk)
        n += len(chunk)


class Run:
    """Laying out one version's zips: what they used and found. Paths are relative to base."""

    def __init__(self, base, budget, scratch):
        self.base, self.left, self.scratch = base, budget, scratch
        self.entries = self.bytes = self.files = self.skipped = self.temp = 0
        self.written, self.capped, self.findings = [], [], []
        self.hashes = {}    # {path: (size, sha1)} of what was written whole, and of each opened archive
        self.opened = []    # paths of archives inside archives, written as folders of their entries

    def rel(self, p):
        return p.relative_to(self.base).as_posix()

    def note(self, what, path, context=None, tier="review"):
        self.findings.append(finding(what, path, context, tier))

    def hold(self):
        self.temp += 1
        return self.scratch / f"{self.temp}.zip"


def expand(run, source, out, depth=1):
    """Write the wanted entries of the zip at `source` under the folder `out`."""
    here = run.rel(out)
    try:
        zf = zipfile.ZipFile(source)
    except (zipfile.BadZipFile, OSError, EOFError, ValueError) as e:
        run.note("not a readable zip", here, type(e).__name__)
        return
    writer = Writer(out)
    with zf:
        todo = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            run.entries += 1
            rel, climbed = clean(info.filename)
            if not rel:
                continue
            if climbed:
                run.note("entry path leaves the archive", f"{here}/{rel}", info.filename[:200])
            if wanted(rel):
                todo.append((rank(ManifestFile(rel, info.file_size, "")), info, rel))
        for _, info, rel in sorted(todo, key=lambda t: t[0]):
            shown = f"{here}/{rel}"
            if run.files >= MAX_FILES:
                run.skipped += 1
                continue
            if info.flag_bits & 0x1:
                run.note("entry encrypted, not readable", shown, tier="alert")
                continue
            nested = ext_of(rel) in ARCHIVE
            if nested and depth >= MAX_DEPTH:
                run.note(f"zip nested more than {MAX_DEPTH} deep, not opened", shown, tier="alert")
                continue
            try:
                src = zf.open(info)
            except NotImplementedError:
                run.note("entry not readable here", shown, f"compression method {info.compress_type}", tier="alert")
                continue
            except Exception as e:  # noqa: BLE001 - a damaged entry is reported, not fatal
                run.note("entry not readable here", shown, type(e).__name__)
                continue
            with src:
                if nested:
                    held = run.hold()
                    digest = hashlib.sha1()
                    try:
                        with open(held, "xb") as fh:
                            n, whole = copy(src, fh, run.left, digest)
                    except Exception as e:  # noqa: BLE001
                        held.unlink(missing_ok=True)
                        run.note("entry not readable here", shown, type(e).__name__)
                        continue
                    if not whole:
                        held.unlink()
                        run.capped.append(shown)
                        continue
                    run.hashes[shown] = (n, digest.hexdigest())
                    run.opened.append(shown)
                    expand(run, held, out / rel, depth + 1)
                    held.unlink()
                    continue
                put(run, writer, rel, src, info.file_size, shown)


def put(run, writer, rel, src, size, shown):
    """Write one entry of `size` bytes, as its header states, from the stream `src`."""
    try:
        fh, target = writer.open(rel)
    except OSError as e:
        run.note("entry could not be written", shown, str(e)[:200])
        return
    with fh:
        run.files += 1
        run.written.append(run.rel(target))
        # zipfile returns no more than the header's size, so an entry that claims to
        # fit is read whole or found damaged; one that claims not to is read to its head.
        limit = run.left if size <= run.left else HEAD
        digest = hashlib.sha1()
        try:
            n, whole = copy(src, fh, max(limit, 0), digest)
        except Exception as e:  # noqa: BLE001 - keep what was read; the scan sees its head
            run.note("entry damaged, read in part", run.rel(target), type(e).__name__)
            return
        if whole:
            run.left = max(0, run.left - n)
            run.bytes += n
            run.hashes[run.rel(target)] = (n, digest.hexdigest())
        else:
            fh.truncate(HEAD)
            run.capped.append(run.rel(target))


def unfreeze(run, local):
    """Write the entries of the PyInstaller app at `local`, if it is one, beside it. Returns
    whether it was one."""
    try:
        if local.stat().st_size > MAX_FROZEN:
            return False
        data = local.read_bytes()
    except OSError:
        return False
    pos = frozen.find(data)
    if pos < 0:
        return False
    out = local.with_name(local.name + ".pyinstaller")
    here = run.rel(out)
    try:
        items = frozen.entries(data, pos)
    except (frozen.FrozenError, ValueError) as e:
        run.note("PyInstaller archive not readable", run.rel(local), str(e)[:200])
        return True
    writer = Writer(out)
    names = {e.name for e in items}
    for e in items:
        run.entries += 1
        if e.kind in frozen.SKIPPED:
            continue
        rel, climbed = clean(e.name)
        if not rel:
            continue
        if climbed:
            run.note("entry path leaves the archive", f"{here}/{rel}", e.name[:200])
        if e.data is None:
            run.note("entry damaged, not read", f"{here}/{rel}", e.error)
            continue
        if e.kind in frozen.PYZ:
            pyz(run, writer, rel, e.data, f"{here}/{rel}", crypto=frozen.CRYPTO_KEY in names)
            continue
        if e.kind in frozen.CODE:
            rel += ".pyc"
        elif not wanted(rel):
            continue
        if run.files >= MAX_FILES:
            run.skipped += 1
            continue
        if ext_of(rel) in ARCHIVE:
            held = run.hold()
            held.write_bytes(e.data)
            run.hashes[f"{here}/{rel}"] = (len(e.data), hashlib.sha1(e.data).hexdigest())
            run.opened.append(f"{here}/{rel}")
            expand(run, held, out / rel, 2)
            held.unlink()
            continue
        put(run, writer, rel, io.BytesIO(e.data), len(e.data), f"{here}/{rel}")
    return True


def pyz(run, writer, rel, blob, shown, crypto):
    """Write a PYZ's members under the folder `rel`, each module as `name.pyc`."""
    run.hashes[shown] = (len(blob), hashlib.sha1(blob).hexdigest())
    run.opened.append(shown)
    try:
        members = frozen.pyz_members(blob)
    except frozen.FrozenError as e:
        run.note("PYZ archive not readable", shown, str(e)[:200])
        return
    unread = []
    for name, kind, data, err in members:
        run.entries += 1
        mrel, climbed = clean(name if kind == frozen.PYZ_DATA else f"{name}.pyc")
        if not mrel:
            continue
        if climbed:
            run.note("entry path leaves the archive", f"{shown}/{mrel}", name[:200])
        if data is None:
            unread.append((mrel, err))
            continue
        if run.files >= MAX_FILES:
            run.skipped += 1
            continue
        put(run, writer, f"{rel}/{mrel}", io.BytesIO(data), len(data), f"{shown}/{mrel}")
    if unread and crypto:
        run.note("PyInstaller modules encrypted, not readable", shown, f"{len(unread)} modules", tier="alert")
    else:
        for mrel, err in unread[:NAMED]:
            run.note("entry damaged, not read", f"{shown}/{mrel}", err)


def lay_out(dest, zips, budget, scratch, inner=None):
    """Replace each zip under dest (paths relative to it) with a folder of its wanted entries,
    then write each PyInstaller app's entries beside it, loose or laid out from a zip. Together
    they write at most `budget` bytes, heads of the entries past it aside. `scratch` holds the
    zips while they are read. `inner`, a dict, is filled with {path: (size, sha1)} for each file
    written whole, opened archives standing as themselves. Returns (findings, summary by path)."""
    scratch.mkdir(parents=True, exist_ok=True)
    run, summary = Run(dest, budget, scratch), {}
    for path in sorted(zips):
        local = dest / path
        if not local.is_file():
            summary[path] = {"left out": "not downloaded"}
            continue
        held = run.hold()
        shutil.move(local, held)
        before = (run.entries, len(run.written), run.bytes, len(run.capped), run.skipped)
        expand(run, held, local)
        held.unlink()
        summary[path] = {"entries": run.entries - before[0], "written": len(run.written) - before[1],
                         "bytes": run.bytes - before[2], "capped": run.capped[before[3]:][:NAMED]}
        if run.skipped > before[4]:
            run.note(f"more than {MAX_FILES} entries to write, the rest not read", path,
                     f"{run.skipped - before[4]} not read", tier="alert")
    for local in sorted(p for p in dest.rglob("*") if p.suffix.lower() in FROZEN_EXT
                        and p.is_file() and not p.is_symlink()):
        path = run.rel(local)
        before = (run.entries, len(run.written), run.bytes, len(run.capped), run.skipped)
        if not unfreeze(run, local):
            continue
        summary[path] = {"pyinstaller": True, "entries": run.entries - before[0],
                         "written": len(run.written) - before[1], "bytes": run.bytes - before[2],
                         "capped": run.capped[before[3]:][:NAMED]}
        if run.skipped > before[4]:
            run.note(f"more than {MAX_FILES} entries to write, the rest not read", path,
                     f"{run.skipped - before[4]} not read", tier="alert")
    for p in run.capped[:NAMED]:
        run.note("entry past the version's limit, read in part", p)
    if len(run.capped) > NAMED:
        rest = run.capped[NAMED:]
        run.note(f"{len(rest)} more entries past the version's limit", rest[0], ", ".join(rest[:5]))
    if inner is not None:
        inside = tuple(p + "/" for p in run.opened)
        inner.update({p: v for p, v in run.hashes.items() if not p.startswith(inside)})
    return run.findings, summary

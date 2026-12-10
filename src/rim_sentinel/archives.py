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
"""

import shutil
import zipfile
from pathlib import PurePosixPath

from .fetch import ARCHIVE, INERT, ManifestFile, ext_of, rank, skipped_dir

MAX_DEPTH = 3
MAX_FILES = 20000  # entries written from one version's zips
HEAD = 4096        # bytes kept of an entry past the budget
NAMED = 20         # entries past the budget named one by one; the rest are counted
CHUNK = 1 << 20
# 1.7's uploader bakes art and sound into Assets.zip as `.dds.split` pieces, listed in a
# bake.manifest and a textures.info.
BAKED = {".split", ".manifest", ".info"}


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


def copy(src, dst, limit):
    """Copy src to dst, at most limit bytes. Returns (bytes written, whether src ended). The first
    read is HEAD bytes: zipfile checks an entry's CRC as it reaches the end, so a damaged entry
    read in one go would leave nothing, where this leaves its head."""
    n = 0
    while True:
        chunk = src.read(min(HEAD if n == 0 else CHUNK, limit - n + 1))
        if not chunk:
            return n, True
        if n + len(chunk) > limit:
            dst.write(chunk[:limit - n])
            return limit, False
        dst.write(chunk)
        n += len(chunk)


class Run:
    """Laying out one version's zips: what they used and found. Paths are relative to base."""

    def __init__(self, base, budget, scratch):
        self.base, self.left, self.scratch = base, budget, scratch
        self.entries = self.bytes = self.files = self.skipped = self.temp = 0
        self.written, self.capped, self.findings = [], [], []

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
                    try:
                        with open(held, "xb") as fh:
                            _, whole = copy(src, fh, run.left)
                    except Exception as e:  # noqa: BLE001
                        held.unlink(missing_ok=True)
                        run.note("entry not readable here", shown, type(e).__name__)
                        continue
                    if not whole:
                        held.unlink()
                        run.capped.append(shown)
                        continue
                    expand(run, held, out / rel, depth + 1)
                    held.unlink()
                    continue
                try:
                    fh, target = writer.open(rel)
                except OSError as e:
                    run.note("entry could not be written", shown, str(e)[:200])
                    continue
                with fh:
                    run.files += 1
                    run.written.append(run.rel(target))
                    # zipfile returns no more than the header's size, so an entry that claims to
                    # fit is read whole or found damaged; one that claims not to is read to its head.
                    limit = run.left if info.file_size <= run.left else HEAD
                    try:
                        n, whole = copy(src, fh, max(limit, 0))
                    except Exception as e:  # noqa: BLE001 - keep what was read; the scan sees its head
                        run.note("entry damaged, read in part", run.rel(target), type(e).__name__)
                        continue
                    if whole:
                        run.left = max(0, run.left - n)
                        run.bytes += n
                    else:
                        fh.truncate(HEAD)
                        run.capped.append(run.rel(target))


def lay_out(dest, zips, budget, scratch):
    """Replace each zip under dest (paths relative to it) with a folder of its wanted entries.
    The zips' entries together write at most `budget` bytes, heads of the entries past it
    aside. `scratch` holds the zips while they are read. Returns (findings, summary by zip)."""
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
    for p in run.capped[:NAMED]:
        run.note("entry past the version's limit, read in part", p)
    if len(run.capped) > NAMED:
        rest = run.capped[NAMED:]
        run.note(f"{len(rest)} more entries past the version's limit", rest[0], ", ".join(rest[:5]))
    return run.findings, summary

"""Download the parts of a Workshop version that can hold code, and scan them.

DepotDownloader logs in anonymously, as steamcmd does for RimWorld's Workshop. One call lists a
version's files with a SHA-1 and size each (-manifest-only, no content). A second fetches only
the files picked here (-filelist). Images, sound, fonts, text and archives other than zips are
skipped: the scanner reads nothing in them but their first four bytes, and nothing loads them as
code without a loader in an assembly, which the scan sees. Folders the scanner itself skips
(.git, obj, .vs, .idea, node_modules) are not fetched either. Zips are fetched, up to a size, so
their entries can be scanned (archives.py). A version whose code files and zips all match the
last version's by SHA-1 is not downloaded at all.

Each DepotDownloader call is one anonymous Steam login, and Steam limits logins per address, so
calls are spaced (login_gap seconds apart) and a refused login stops the run instead of burning
retries; the version stays queued for the next run.

Subprocesses get HOME under the data folder, so DepotDownloader's own config lands there too.
"""

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath

APPID = "294100"

# Extensions nothing runs: art, sound, fonts, text, source and editor files.
INERT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".dds", ".psd", ".tga", ".xcf", ".svg", ".webp", ".kra",
    ".ase", ".aseprite", ".tif", ".tiff", ".ico", ".exr", ".hdr",
    ".ogg", ".wav", ".mp3", ".flac", ".m4a", ".mp4", ".webm", ".mov",
    ".ttf", ".otf",
    ".xml", ".txt", ".md", ".json", ".csv", ".html", ".htm", ".css", ".yml", ".yaml", ".ini", ".cfg",
    ".pdf", ".po", ".pot", ".rtf", ".log", ".xsd", ".xslt",
    ".cs", ".csproj", ".sln", ".props", ".targets", ".user", ".pdb", ".mdb", ".resx",
    ".shader", ".cginc", ".hlsl", ".glsl", ".mat", ".meta", ".asset", ".prefab", ".unity",
    ".blend", ".blend1", ".fbx", ".obj", ".gitignore", ".gitattributes", ".editorconfig",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".bz2",
    ".fingerprint", ".roles", ".stamps",  # 1.7's uploader writes these beside Assets.zip, new each upload
}
# mod-scan's own SkipDirs, matched the same way (exact, case-sensitive).
SKIP_DIRS = {".git", "obj", ".vs", ".idea", "node_modules"}
ASSEMBLY = {".dll", ".exe"}
ARCHIVE = {".zip"}  # opened and scanned inside (archives.py); in INERT too, for when that is off
NATIVE = {".so", ".dylib", ""}


class FetchError(Exception):
    pass


class LoginRefused(FetchError):
    """Steam refused the anonymous login: stop this run, try again next run."""


class ScanError(Exception):
    pass


@dataclass
class ManifestFile:
    path: str
    size: int
    sha1: str


@dataclass
class Selection:
    code: list = field(default_factory=list)      # fetched and scanned
    archives: list = field(default_factory=list)  # zips fetched, their entries scanned
    inert: list = field(default_factory=list)     # skipped by extension
    capped: list = field(default_factory=list)    # code-like, skipped by the size cap


def parse_manifest(text):
    """Files of a DepotDownloader -manifest-only listing; directories are dropped.

    Rows are `size chunks sha1 flags name`, flags in hex (0x40 is a directory), and the name
    may hold spaces.
    """
    out, started = [], False
    for line in text.splitlines():
        if not started:
            started = line.strip().startswith("Size") and line.rstrip().endswith("Name")
            continue
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        size, _chunks, sha, flags, name = parts
        try:
            if int(flags, 16) & 0x40:
                continue
            out.append(ManifestFile(name.replace("\\", "/"), int(size), sha.lower()))
        except ValueError:
            continue
    if not started:
        raise FetchError("manifest listing has no file table")
    return out


def ext_of(path):
    name = PurePosixPath(path).name
    return PurePosixPath(name).suffix.lower() if "." in name[1:] else ""


def skipped_dir(path):
    return any(part in SKIP_DIRS for part in path.split("/")[:-1])


def rank(f):
    e = ext_of(f.path)
    return (0 if e in ASSEMBLY else 1 if e in NATIVE else 3 if e in ARCHIVE else 2, f.size, f.path)


def select(files, cap_bytes, archive_bytes=0):
    """Split a version's files. Code first, smallest first within a kind, until cap_bytes; then
    zips of at most archive_bytes each in what is left. archive_bytes 0 skips zips as inert."""
    sel, used = Selection(), 0
    for f in sorted(files, key=rank):
        if archive_bytes and ext_of(f.path) in ARCHIVE and not skipped_dir(f.path):
            if f.size <= archive_bytes and used + f.size <= cap_bytes:
                sel.archives.append(f)
                used += f.size
            else:
                sel.capped.append(f)
        elif ext_of(f.path) in INERT or skipped_dir(f.path):
            sel.inert.append(f)
        elif used + f.size <= cap_bytes:
            sel.code.append(f)
            used += f.size
        else:
            sel.capped.append(f)
    return sel


def _tail(p, n=8):
    text = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()
    return " | ".join(text[-n:])


LOGIN_FAILED = ("RateLimitExceeded", "Unable to login", "Failed to connect", "AccountLogonDenied")


class DepotDownloader:
    def __init__(self, dotnet, dll, home, timeout=1200, login_gap=10.0):
        self.dotnet, self.dll, self.home, self.timeout = dotnet, str(dll), home, timeout
        self.login_gap, self.last_start = login_gap, 0.0

    def _run(self, args, cwd):
        wait = self.last_start + self.login_gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last_start = time.monotonic()
        p = self._call(args, cwd)
        out = (p.stdout or "") + (p.stderr or "")
        for marker in LOGIN_FAILED:
            if marker in out:
                raise LoginRefused(f"{marker}: {_tail(p, 3)}")
        return p

    def _call(self, args, cwd):
        self.home.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, HOME=str(self.home), DOTNET_CLI_TELEMETRY_OPTOUT="1")
        try:
            return subprocess.run(
                [self.dotnet, self.dll, "-app", APPID, *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, errors="replace", timeout=self.timeout, check=False,
            )
        except subprocess.TimeoutExpired:
            raise FetchError(f"DepotDownloader passed {self.timeout} s") from None

    def manifest(self, hcontent, work):
        d = work / "manifest"
        shutil.rmtree(d, ignore_errors=True)
        p = self._run(["-ugc", hcontent, "-manifest-only", "-dir", str(d)], cwd=work)
        listing = d / f"manifest_{APPID}_{hcontent}.txt"
        if not listing.is_file():
            raise FetchError(f"no manifest (exit {p.returncode}): {_tail(p)}")
        return listing.read_text(encoding="utf-8", errors="replace")

    def download(self, hcontent, paths, dest, work):
        lst = work / "filelist.txt"
        lst.write_text("".join(p + "\n" for p in paths), encoding="utf-8")
        p = self._run(["-ugc", hcontent, "-dir", str(dest), "-filelist", str(lst)], cwd=work)
        missing = [x for x in paths if not (dest / x).is_file()]
        if missing:
            raise FetchError(f"{len(missing)} of {len(paths)} files missing (exit {p.returncode}): {_tail(p)}")
        shutil.rmtree(dest / ".DepotDownloader", ignore_errors=True)


class ModScan:
    def __init__(self, dotnet, dll, known, home, timeout=900):
        self.dotnet, self.dll, self.known, self.home, self.timeout = dotnet, str(dll), known, home, timeout

    def scan(self, root, out):
        self.home.mkdir(parents=True, exist_ok=True)
        cmd = [self.dotnet, self.dll, "--out", str(out)]
        if self.known and self.known.is_file():
            cmd += ["--known", str(self.known)]
        env = dict(os.environ, HOME=str(self.home), DOTNET_CLI_TELEMETRY_OPTOUT="1")
        try:
            p = subprocess.run(cmd + [str(root)], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors="replace", timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            raise ScanError(f"mod-scan passed {self.timeout} s") from None
        jsonl = out / "findings.jsonl"
        if p.returncode != 0 or not jsonl.is_file():
            raise ScanError(f"mod-scan exit {p.returncode}: {_tail(p)}")
        with open(jsonl, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

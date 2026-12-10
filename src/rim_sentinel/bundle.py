"""Check a mod's bundled Python against what upstream published, from Steam's manifest alone.

A mod that ships Python ships thousands of files the scanner does not read. The Steam manifest
holds each file's SHA-1, so the bundle can be compared with upstream without downloading the
mod: each installed package (named by its *.dist-info folder) against its wheel on PyPI, or its
sdist when PyPI has no wheel for the runtime, and the interpreter and standard library against
the python-build-standalone build its BUILD file names. A Windows Python with no BUILD file is
taken for python.org's, the build PyInstaller and Python's own embeddable package copy: its
python3XY.dll gives the exact version, and its files are compared with python.org's embeddable
package of that version, names matched without regard to case as Windows matches them. Archives
are read in memory, checked against the digest their index publishes (python.org gives older
releases an MD5 and a size only), and never extracted or run.

A PyInstaller app's base_library.zip, the standard library modules Python needs to start,
compiled on the build machine, is in no upstream archive. Its modules are read while the download
is at hand (read_libraries, pycode.py) and compared with CPython's source of the interpreter's
version from python.org, compiled at each optimisation level by that release, or by the closest
release of its minor version that uv offers when it has no build of that one (pycode.py says what
a module whose instructions alone differ is then taken for). The app's PYZ archive, which holds
every other module it imports, is compared the same way, its members with a standard library name
only: the rest are the app's own and its packages', which no CPython source holds.

What is left over is the point of the check: files no upstream archive put there.
"""

import base64
import binascii
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from . import frozen, pycode

# Steam's manifest gives an empty file an all-zero SHA-1.
EMPTY_SHA1 = hashlib.sha1(b"").hexdigest()
PBS = "https://github.com/astral-sh/python-build-standalone/releases/download"
PYORG = "https://www.python.org"
PYORG_ARCH = {"win_amd64": "amd64", "win32": "win32", "win_arm64": "arm64"}
# python.org's version resource encodes micro * 1000 + release level * 10 + serial in the third
# field (PC/python_ver_rc.h); level 15 is a final release.
LEVELS = {10: "a", 11: "b", 12: "rc", 15: ""}
DLL = re.compile(r"(?i)python3\d+\.dll")
# The Universal C Runtime a frozen app carries beside its interpreter. PyInstaller copies it from
# the Windows SDK on the machine that built the app; Microsoft publishes that SDK on NuGet.
UCRT = re.compile(r"(?i)ucrtbase\.dll|api-ms-win-[a-z0-9-]+\.dll")
UCRT_BASE = "ucrtbase.dll"
UCRT_ARCH = {"win_amd64": "x64", "win32": "x86", "win_arm64": "arm64"}
UCRT_ENTRY = re.compile(r"c/Redist/[^/]+/ucrt/DLLs/(x64|x86|arm64)/([^/]+\.dll)", re.I)
NUGET = "https://api.nuget.org"
SDK_PACKAGE = "microsoft.windows.sdk.cpp"
FIRST_PBS_BUILD = date(2019, 1, 1)
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,99}")
# Archives are read whole into memory; a larger one is left unchecked.
MAX_ARCHIVE = 300 << 20
# Most bytes one archive may unpack to while its files are hashed.
MAX_UNPACKED = 4 << 30
# Bump when wheel_files or tar_files change what they return, so cached hashes are read again.
CACHE_FORMAT = 1
# Files an installer writes for itself; they never match the wheel's copy.
INSTALLER_FILES = {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json"}
# What may sit in a *.dist-info or *.egg-info folder without being code.
RECORD_NAMES = re.compile(r"RECORD|INSTALLER|REQUESTED|METADATA|WHEEL|PKG-INFO|(not-)?zip-safe"
                          r"|(LICEN[CS]E|COPYING|NOTICE|AUTHORS)[^/]*|[^/]+\.(txt|json|md|rst|jws)")
# Files Python runs or reads when it starts: a .pth line that begins with `import` is executed.
STARTUP = re.compile(r"(?i)[^/]+\.(pth|_pth)|(site|user)customize\.py")
# The marker uv writes into each Python it manages (crates/uv-python-managed/src/managed.rs).
UV_MARKER_SHA1 = hashlib.sha1(
    b"[externally-managed]\nError=This Python installation is managed by uv and should not be modified.\n").hexdigest()
# python-build-standalone's name for each Windows wheel platform.
PBS_ARCH = {"win_amd64": "x86_64", "win32": "i686", "win_arm64": "aarch64"}
# Top-level folders and modules of an sdist that a build from source does not install.
NOT_INSTALLED = {"tests", "test", "testing", "docs", "doc", "examples", "example", "benchmarks", "bench",
                 "scripts", "tools", "setup", "conftest", "noxfile", "tasks"}


LIBRARY = "base_library.zip"   # PyInstaller's archive of the standard library it starts with
PYZ_SUFFIX = ".pyz"             # PyInstaller's archive of every other module, in X.exe.pyinstaller/
MAX_LIBRARY_MODULES = 5000
MAX_PYC = 16 << 20
MAX_FROZEN = 512 << 20          # as archives.py: a larger program was not opened
COMPILE_S = 900                 # most one compile of a standard library may take


class BundleError(Exception):
    pass


class NotFound(BundleError):
    pass


class Unreachable(BundleError):
    """Upstream was not reached, or the check's time ran out: a later check may get further."""


def get_bytes(url, timeout=120, tries=3, limit=MAX_ARCHIVE):
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "rim-sentinel"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                size = r.headers.get("Content-Length")
                if limit and size and size.isdigit() and int(size) > limit:
                    raise BundleError(f"{url}: {int(size) >> 20} MB, over the {limit >> 20} MB cap")
                chunks, total = [], 0
                while chunk := r.read(1 << 20):
                    chunks.append(chunk)
                    total += len(chunk)
                    if limit and total > limit:
                        raise BundleError(f"{url}: over the {limit >> 20} MB cap")
                return b"".join(chunks)
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if e.code in (404, 410):
                raise NotFound(f"{url}: {last}") from None
            if e.code in (400, 401, 403):
                break
        except (OSError, http.client.HTTPException) as e:  # URLError, timeouts, resets, a body cut short
            last = type(e).__name__
        if attempt + 1 < tries:
            time.sleep(3 * 2**attempt)
    raise Unreachable(f"{url}: {last}")


@dataclass
class Runtime:
    root: str | None   # the folder holding the interpreter ("" for the mod's top folder); None for a bare site-packages
    site: str | None   # .../site-packages, None for a Python without one, such as Python's embeddable build
    pyver: str = None  # "3.12"
    platform: str = None  # a wheel platform such as win_amd64 or manylinux_x86_64
    system: str = None    # "windows" or "unix", from the layout
    platform_assumed: bool = False  # Windows with no extension module naming one: x64 is tried first
    report: dict = field(default_factory=dict)

    @property
    def base(self):
        return self.site if self.root is None else self.root


def manifest_index(files):
    """{path: sha1} with empty files given the real empty-file hash."""
    return {f.path: (EMPTY_SHA1 if f.size == 0 else f.sha1) for f in files}


def _under(path, base):
    return not base or path.startswith(base + "/")


def owner(path, runtimes):
    """The index of the innermost runtime holding path, or None."""
    best = None
    for i, rt in enumerate(runtimes):
        if _under(path, rt.base) and (best is None or len(rt.base) > len(runtimes[best].base)):
            best = i
    return best


def extension_tags(paths):
    """(Python version, wheel platform) most compiled extension modules among paths were built for, by their names."""
    seen = Counter()
    for p in paths:
        name = p.rsplit("/", 1)[-1]
        m = re.search(r"\.cp3(\d+)-(win_amd64|win32|win_arm64)\.pyd$", name)
        if m:
            seen[(f"3.{m.group(1)}", m.group(2))] += 1
            continue
        m = re.search(r"\.cpython-3(\d+)-(x86_64|aarch64|i686)-linux-(gnu|musl)\.so$", name)
        if m:
            seen[(f"3.{m.group(1)}", f"{'many' if m.group(3) == 'gnu' else 'musl'}linux_{m.group(2)}")] += 1
    return seen.most_common(1)[0][0] if seen else (None, None)


def find_runtimes(index):
    """Each bundled Python, found by its interpreter or its site-packages folder. Python's own
    embeddable build has no site-packages: its standard library is a zip beside python3XY.dll."""
    found = {}
    for p in index:
        if "site-packages/" in p.lower():
            continue  # a file named like an interpreter inside site-packages does not start a runtime
        folder, _, name = p.rpartition("/")
        m = re.fullmatch(r"(?i)python3(\d+)\.dll", name)
        if m:
            found.setdefault(folder, Runtime(folder, None, f"3.{m.group(1)}", system="windows"))
            continue
        m = re.fullmatch(r"(?:(.*)/)?lib/python(3\.\d+)/os\.py", p)
        if m:
            found.setdefault(m.group(1) or "", Runtime(m.group(1) or "", None, m.group(2), system="unix"))
    # Pythons do not nest: an interpreter name inside another runtime's folder is the outer one's file.
    found = {r: rt for r, rt in found.items() if not any(o != r and _under(r, o) for o in found)}
    bare = []
    for site in sorted({p[: p.lower().index("site-packages/") + len("site-packages")]
                        for p in index if "site-packages/" in p.lower()}):
        win = re.fullmatch(r"(?i)(?:(.*)/)?lib/site-packages", site)
        unix = re.fullmatch(r"(?:(.*)/)?lib/python(3\.\d+)/site-packages", site)
        if not (win or unix):
            bare.append(Runtime(None, site))
            continue
        rt = found.get((win or unix).group(1) or "")
        if rt is None:  # no interpreter beside it, so only the site-packages folder is the runtime's
            bare.append(Runtime(None, site, unix.group(2) if unix else None, system="unix" if unix else "windows"))
        elif rt.site is None:
            rt.site = site
    runtimes = [found[k] for k in sorted(found)] + bare
    mine = [[] for _ in runtimes]
    for p in index:
        i = owner(p, runtimes)
        if i is not None:
            mine[i].append(p)
    for rt, paths in zip(runtimes, mine, strict=True):
        pyver, platform = extension_tags(paths)
        rt.pyver = rt.pyver or pyver
        if platform:
            rt.platform = platform
        elif rt.system == "windows":
            rt.platform, rt.platform_assumed = "win_amd64", True
    return runtimes


def dists(site, index):
    """(name, version) of each package installed in site, from its .dist-info or .egg-info folder or file."""
    if site is None:
        return []
    found = set()
    for p in index:
        if not p.startswith(site + "/"):
            continue
        top = p[len(site) + 1:].split("/", 1)[0]
        m = re.fullmatch(r"(.+?)-([^-]+?)(?:-py\d+(?:\.\d+)?)?\.(?:dist|egg)-info", top)
        if m:
            found.add((m.group(1), m.group(2)))
    return sorted(found)


def platform_fits(platform, tags):
    if platform.startswith(("manylinux_", "musllinux_")):
        family, arch = platform.split("_", 1)
        pat = rf"(manylinux(1|2010|2014|_\d+_\d+)|linux)_{arch}" if family == "manylinux" else rf"musllinux_\d+_\d+_{arch}"
        return any(re.fullmatch(pat, t) for t in tags)
    return platform in tags


def wheel_rank(filename, pyver, platform):
    """How well a wheel fits the runtime, higher is better; None when it cannot be installed there."""
    parts = filename[:-4].split("-")
    if len(parts) < 5:
        return None
    pys, abis, plats = (set(t.split(".")) for t in parts[-3:])
    cp = f"cp{pyver.replace('.', '')}" if pyver else None
    if "any" in plats:
        prank = 0
    elif platform and platform_fits(platform, plats):
        prank = 1
    else:
        return None
    if cp and cp in pys and cp in abis:
        return (prank, 3)
    if cp and "abi3" in abis and any(re.fullmatch(r"cp3\d+", t) and int(t[3:]) <= int(cp[3:]) for t in pys):
        return (prank, 2)
    if "none" in abis and (pys & ({"py3"} | ({f"py{cp[2:]}", cp} if cp else set()))):
        return (prank, 1)
    return None


def _spend(left, n):
    """Count n unpacked bytes against left[0], the archive's budget."""
    left[0] -= n
    if left[0] < 0:
        raise BundleError(f"unpacks to more than {MAX_UNPACKED >> 30} GB")


def _hash_stream(f, left=None):
    """SHA-1 of a stream, its bytes counted against the budget `left` when one is given."""
    h = hashlib.sha1()
    for chunk in iter(lambda: f.read(1 << 20), b""):
        if left is not None:
            _spend(left, len(chunk))
        h.update(chunk)
    return h.hexdigest()


def wheel_files(data):
    """{path under site-packages: sha1} for what installing the wheel writes there."""
    out, left = {}, [MAX_UNPACKED]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name, parts = info.filename, info.filename.split("/")
            if parts[0].endswith(".data"):
                if len(parts) < 3 or parts[1] not in ("purelib", "platlib"):
                    continue  # scripts, headers and data land outside site-packages
                name = "/".join(parts[2:])
            if parts[0].endswith(".dist-info") and parts[-1] in INSTALLER_FILES:
                continue
            with z.open(info) as f:
                out[name] = _hash_stream(f, left)
    return out


def tar_files(data, strip=1):
    """{path with the first `strip` components removed: sha1} for each regular file in a tarball or zip."""
    out, left = {}, [MAX_UNPACKED]
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                parts = info.filename.split("/")[strip:]
                if not info.is_dir() and parts:
                    with z.open(info) as f:
                        out["/".join(parts)] = _hash_stream(f, left)
        return out
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
        for m in t:
            _spend(left, m.size)  # reaching the next member unpacks this one, read or skipped
            parts = m.name.split("/")[strip:]
            if m.isfile() and parts:
                out["/".join(parts)] = _hash_stream(t.extractfile(m))
    return out


class Upstream:
    """Fetches and hashes upstream archives, keeping each archive's file hashes by its SHA-256.
    Past `deadline` (time.monotonic()) nothing more is fetched; cached hashes are still read."""

    def __init__(self, get=get_bytes, cache=None, deadline=None, compiler=None):
        self.get, self.cache, self.deadline = get, cache, deadline
        self.compiler = compiler or UvCompiler(cache.parent if cache else None)
        if cache:
            cache.mkdir(parents=True, exist_ok=True)

    def left(self, most):
        """Seconds left for a step that may take `most`; Unreachable once the deadline passed."""
        if self.deadline is None:
            return most
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Unreachable("the check's time ran out first")
        return min(most, left)

    def fetch(self, url):
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise Unreachable(f"{url.rsplit('/', 1)[-1]}: the check's time ran out first")
        return self.get(url)

    def files(self, url, sha256, reader, kind, size=None, md5=None, sha512=None):
        """An archive's {path: sha1}, checked against the SHA-256 its index publishes, or the
        SHA-512 NuGet's catalog publishes, or, for an index that publishes neither, against its
        MD5 and exact size. The MD5 guards against a download cut short or swapped in transit, not
        against python.org itself: the index and the archive come from the same host over HTTPS."""
        name = url.rsplit("/", 1)[-1]
        if re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
            key, check = sha256, lambda d: hashlib.sha256(d).hexdigest() == sha256
        elif re.fullmatch(r"[0-9a-f]{128}", sha512 or ""):
            key, check = f"sha512-{sha512}", lambda d: hashlib.sha512(d).hexdigest() == sha512
        elif re.fullmatch(r"[0-9a-f]{32}", md5 or "") and size:
            key, check = f"md5-{md5}-{size}", lambda d: len(d) == size and hashlib.md5(d).hexdigest() == md5
        else:
            raise BundleError(f"{name}: its index publishes no SHA-256")
        hit = self.cache / f"{key}.{kind}.v{CACHE_FORMAT}.json" if self.cache else None
        if hit and hit.is_file():
            try:
                return json.loads(hit.read_text())
            except ValueError:
                hit.unlink(missing_ok=True)  # cut short; read the archive again
        if size and size > MAX_ARCHIVE:
            raise BundleError(f"{name}: {size >> 20} MB, over the {MAX_ARCHIVE >> 20} MB cap")
        data = self.fetch(url)
        if not check(data):
            what = "SHA-256" if key == sha256 else "SHA-512" if key.startswith("sha512-") else "MD5 or size"
            raise BundleError(f"{name}: {what} differs from what its index publishes")
        try:
            out = reader(data)
        except BundleError as e:
            raise type(e)(f"{name}: {e}") from None
        except Exception as e:  # noqa: BLE001 - an archive that cannot be read is left unchecked, alone
            raise BundleError(f"{name}: not readable ({type(e).__name__}: {e})") from None
        if hit:
            tmp = hit.with_name(f"{hit.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(out, sort_keys=True))
            os.replace(tmp, hit)
        return out

    def release(self, name, version):
        if not SAFE.fullmatch(name) or not SAFE.fullmatch(version):
            raise BundleError(f"{name!r} {version!r}: not a name PyPI would hold")
        url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json"
        try:
            return json.loads(self.fetch(url))
        except ValueError:
            raise BundleError(f"{url}: not JSON") from None

    def pyorg_files(self, version):
        """python.org's listing of a release's files."""
        if not re.fullmatch(r"3\.\d+\.\d+((a|b|rc)\d+)?", version):
            raise BundleError(f"{version!r}: not a python.org version")
        api = f"{PYORG}/api/v2/downloads"
        try:
            releases = json.loads(self.fetch(f"{api}/release/?name={urllib.parse.quote('Python ' + version)}"))
            ids = [m.group(1) for r in releases if (m := re.search(r"/release/(\d+)/?$", r.get("resource_uri", "")))]
            if not ids:
                raise NotFound(f"python.org lists no release Python {version}")
            listed = json.loads(self.fetch(f"{api}/release_file/?release={ids[0]}"))
        except (ValueError, AttributeError, TypeError):
            raise BundleError(f"python.org's release listing for {version} is not what it should be") from None
        return [f for f in listed if isinstance(f, dict)] if isinstance(listed, list) else []

    def pyorg_assets(self, version):
        """{embeddable package file name: (url, sha256, md5, size)} for a python.org release."""
        out = {}
        for f in self.pyorg_files(version):
            url = f.get("url") or ""
            if url.startswith(f"{PYORG}/ftp/python/") and re.search(r"-embed-(amd64|win32|arm64)\.zip$", url):
                out[url.rsplit("/", 1)[-1]] = (url, f.get("sha256_sum") or "", f.get("md5_sum") or "",
                                               f.get("filesize") or 0)
        return out

    def pyorg_source(self, version):
        """(url, sha256, md5, size) of a python.org release's source tarball."""
        want = f"{PYORG}/ftp/python/{re.match(r'[0-9.]+', version).group()}/Python-{version}.tgz"
        for f in self.pyorg_files(version):
            if f.get("url") == want:
                return want, f.get("sha256_sum") or "", f.get("md5_sum") or "", f.get("filesize") or 0
        raise NotFound(f"python.org lists no Python-{version}.tgz")

    def stdlib_bytecode(self, version):
        """{"version": the compiler's, "levels": {"0": {"a/b.pyc": [full, shape]}, ...}} for CPython's
        standard library at `version`, from python.org's source of that release (pycode.py)."""
        url, sha256, md5, size = self.pyorg_source(version)
        python, used = self.compiler(version, self.left(COMPILE_S))
        work = self.cache.parent / "work" if self.cache else None
        return self.files(url, sha256, lambda d: compile_stdlib(d, python, version, self.left(COMPILE_S), work),
                          f"bytecode-{used}", size=size, md5=md5)

    def sdk_package(self, version):
        """(url, sha512 hex, size) of Microsoft's Windows SDK C++ package at an SDK version, from
        NuGet's registration and catalog."""
        if not re.fullmatch(r"10\.0\.\d{5}\.\d{1,5}", version):
            raise BundleError(f"{version!r}: not a Windows SDK version")
        try:
            leaf = json.loads(self.fetch(f"{NUGET}/v3/registration5-semver1/{SDK_PACKAGE}/{version}.json"))
            content, entry = leaf["packageContent"], leaf["catalogEntry"]
            if not (content.startswith(f"{NUGET}/v3-flatcontainer/{SDK_PACKAGE}/") and entry.startswith(f"{NUGET}/v3/catalog0/")):
                raise BundleError(f"NuGet's record of {SDK_PACKAGE} {version} points off NuGet")
            cat = json.loads(self.fetch(entry))
            if cat.get("id", "").lower() != SDK_PACKAGE or cat.get("version") != version \
                    or cat.get("packageHashAlgorithm") != "SHA512":
                raise BundleError(f"NuGet's catalog entry for {SDK_PACKAGE} {version} is not what it should be")
            sha512 = base64.b64decode(cat["packageHash"], validate=True).hex()
            return content, sha512, int(cat.get("packageSize") or 0)
        except (ValueError, KeyError, TypeError, AttributeError, binascii.Error):
            raise BundleError(f"NuGet's record of {SDK_PACKAGE} {version} is not what it should be") from None

    def pbs_assets(self, build):
        sums = self.fetch(f"{PBS}/{build}/SHA256SUMS").decode("utf-8", "replace")
        return dict(reversed(line.split()) for line in sums.splitlines() if len(line.split()) == 2)


def uv_binary():
    """uv, from PATH or where its installer puts it (a systemd unit's PATH leaves ~/.local/bin out)."""
    found = shutil.which("uv")
    if found:
        return found
    for p in (Path.home() / ".local" / "bin" / "uv", Path.home() / ".cargo" / "bin" / "uv"):
        if p.is_file():
            return str(p)
    return None


class UvCompiler:
    """A CPython to compile a standard library with, from uv's managed Pythons: the exact release
    when uv offers a build of it, else the closest release of the same minor version. Under
    `home`, uv keeps its Pythons and its cache there instead of in the user's home."""

    def __init__(self, home=None):
        self.home = home

    def run(self, args, timeout):
        uv = uv_binary()
        if uv is None:
            raise BundleError("no uv to fetch a Python to compile the standard library with")
        env = dict(os.environ, UV_NO_PROGRESS="1", NO_COLOR="1")
        if self.home:
            self.home.mkdir(parents=True, exist_ok=True)
            env.update(UV_PYTHON_INSTALL_DIR=str(self.home / "python"), UV_CACHE_DIR=str(self.home / "uv-cache"))
        try:
            p = subprocess.run([uv, *args], capture_output=True, text=True, timeout=timeout, env=env,
                               cwd=self.home or None, stdin=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            raise Unreachable(f"uv {args[1]} passed {int(timeout)} s") from None
        if p.returncode:
            raise BundleError(f"uv {' '.join(args[:2])}: {(p.stderr or p.stdout).strip()[-300:]}")
        return p.stdout

    def __call__(self, version, timeout):
        m = re.fullmatch(r"(3)\.(\d+)\.(\d+)", version)
        if not m:
            raise BundleError(f"{version!r}: only a final release's standard library is compiled")
        minor, patch = f"3.{m.group(2)}", int(m.group(3))
        listed = json.loads(self.run(["python", "list", "--all-versions", "--output-format", "json",
                                      "--python-preference", "only-managed", minor], timeout) or "[]")
        found = {r["version"] for r in listed if r.get("implementation") == "cpython"
                 and r.get("variant", "default") == "default" and re.fullmatch(rf"{re.escape(minor)}\.\d+", r.get("version", ""))}
        if not found:
            raise BundleError(f"uv offers no CPython {minor}")
        used = min(found, key=lambda v: (abs(int(v.rsplit(".", 1)[1]) - patch), int(v.rsplit(".", 1)[1])))
        self.run(["python", "install", used], timeout)
        path = self.run(["python", "find", "--no-project", "--python-preference", "only-managed", used], timeout).strip()
        if not path:
            raise BundleError(f"uv installed CPython {used} but does not find it")
        return path, used


def compile_stdlib(data, python, version, timeout, work=None):
    """pycode.compile_lib's output for the Lib folder of a CPython source tarball, compiled by
    `python`. The archive's .py files are written to a scratch folder for that and nothing else."""
    top = f"Python-{version}/Lib/"
    if work:
        work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        lib = Path(tmp) / "Lib"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf:
                if not (m.isfile() and m.name.startswith(top) and m.name.endswith(".py")):
                    continue
                parts = m.name[len(top):].split("/")
                if any(p in ("", ".", "..") for p in parts) or any(p in pycode.SKIP_DIRS for p in parts[:-1]):
                    continue
                dst = lib.joinpath(*parts)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(tf.extractfile(m).read())
        if not lib.is_dir():
            raise BundleError(f"no {top} in the source archive")
        try:
            p = subprocess.run([python, "-I", pycode.__file__, "compile", str(lib)], capture_output=True,
                               timeout=timeout, stdin=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            raise Unreachable(f"compiling the standard library passed {int(timeout)} s") from None
    if p.returncode:
        raise BundleError(f"compiling the standard library failed: {p.stderr.decode('utf-8', 'replace')[-300:]}")
    out = json.loads(p.stdout)
    if not out.get("levels", {}).get("0"):
        raise BundleError("no standard library module compiled")
    return out


def library_kind(path):
    """"zip" for a base_library.zip, "pyz" for a PYZ archive archives.py laid out from a PyInstaller
    app (X.exe.pyinstaller/PYZ.pyz), else None."""
    parts = path.lower().rsplit("/", 2)
    if parts[-1] == LIBRARY:
        return "zip"
    if parts[-1].endswith(PYZ_SUFFIX) and len(parts) > 1 and parts[-2].endswith(".pyinstaller"):
        return "pyz"
    return None


def pyz_minor(root, path):
    """The minor version of the Python that compiled the PYZ at `path`, from its magic number in
    the app beside X.exe.pyinstaller/, or None."""
    app, name = path.rsplit("/", 1)
    exe = root / app[:-len(".pyinstaller")]
    try:
        if exe.stat().st_size > MAX_FROZEN:
            return None
        data = exe.read_bytes()
        pos = frozen.find(data)
        magics = frozen.pyz_magics(data, pos) if pos >= 0 else {}
    except (OSError, frozen.FrozenError, struct.error):
        return None
    magic = next((m for n, m in magics.items() if n.lower() == name.lower()), None)
    if magic is None and len(magics) == 1:
        magic = next(iter(magics.values()))
    return None if magic is None else pycode.minor_of(magic)


def read_libraries(root, paths):
    """{path: {"kind", "modules": {"a/b.pyc": pycode.read() or {"error": why}}}} for each
    base_library.zip and PYZ archive among `paths` that archives.py opened under `root` (it writes
    an opened archive as a folder of its entries; a PYZ's modules as dotted names, "a.b.pyc").
    Read while the download is at hand; the bundle check runs after it is gone."""
    out = {}
    for p in paths:
        kind, folder = library_kind(p), root / p
        if kind is None or not folder.is_dir():
            continue
        found = sorted(folder.rglob("*.pyc"))
        minor = pyz_minor(root, p) if kind == "pyz" else None
        mods = {}
        for f in found[:MAX_LIBRARY_MODULES]:
            rel = f.relative_to(folder).as_posix()
            try:
                if f.stat().st_size > MAX_PYC:
                    mods[rel] = {"error": "too large to read"}
                elif kind == "pyz":
                    mods[rel] = pycode.read_member(f.read_bytes(), minor)
                else:
                    mods[rel] = pycode.read(f.read_bytes())
            except (OSError, pycode.PycError) as e:
                mods[rel] = {"error": str(e)[:200]}
        out[p] = {"kind": kind, "modules": mods, "left_out": max(0, len(found) - MAX_LIBRARY_MODULES)}
    return out


def fixed_version(data):
    """The four numbers of the file version in a PE file's version resource, or None."""
    i = data.find(b"\xbd\x04\xef\xfe")  # VS_FIXEDFILEINFO's signature
    if i < 0 or i + 16 > len(data):
        return None
    ms, ls = int.from_bytes(data[i + 8:i + 12], "little"), int.from_bytes(data[i + 12:i + 16], "little")
    return ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF


def dll_version(data):
    """The Python version python.org's build of python3XY.dll carries in its version resource, as
    "3.11.0" or "3.13.0rc2", or None. Other builds put other numbers there."""
    v = fixed_version(data)
    if v is None:
        return None
    major, minor, third, _ = v
    micro, level, serial = third // 1000, third % 1000 // 10, third % 10
    if major != 3 or level not in LEVELS or (level == 15 and serial):
        return None
    return f"3.{minor}.{micro}{LEVELS[level]}{serial if level != 15 else ''}"


def dll_versions(root, paths):
    """{path: version} for each python3XY.dll among paths (relative to root) that can be read, as
    python.org numbers it, and for each ucrtbase.dll, as its file version ("10.0.26100.4654"),
    which is the version of the Windows SDK it came from."""
    out = {}
    for p in paths:
        name = p.rsplit("/", 1)[-1]
        if not (DLL.fullmatch(name) or name.lower() == UCRT_BASE):
            continue
        try:
            data = (root / p).read_bytes()
        except OSError:
            continue
        if DLL.fullmatch(name):
            v = dll_version(data)
        else:
            v = ".".join(map(str, fixed_version(data) or ())) or None
        if v:
            out[p] = v
    return out


def ucrt_files(data):
    """{"x64/ucrtbase.dll": sha1, ...}: the redistributable UCRT in a Windows SDK package, by
    architecture, names in lower case. Nothing else in the package is read."""
    out, left = {}, [MAX_UNPACKED]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if m := UCRT_ENTRY.fullmatch(info.filename):
                with z.open(info) as f:
                    out[f"{m.group(1).lower()}/{m.group(2).lower()}"] = _hash_stream(f, left)
    return out


def zip_files(data):
    """{path: sha1} for every file in a zip."""
    out, left = {}, [MAX_UNPACKED]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if not info.is_dir():
                with z.open(info) as f:
                    out[info.filename] = _hash_stream(f, left)
    return out


def build_of(sha1):
    """The python-build-standalone build date whose BUILD file has this SHA-1, found by hashing dates."""
    d, last = FIRST_PBS_BUILD, date.today() + timedelta(days=2)
    while d <= last:
        s = d.strftime("%Y%m%d")
        if sha1 in (hashlib.sha1(s.encode()).hexdigest(), hashlib.sha1(f"{s}\n".encode()).hexdigest()):
            return s
        d += timedelta(days=1)
    return None


def is_bytecode(path):
    return path.endswith(".pyc") and "/__pycache__/" in f"/{path}"


def compare(index, prefix, upstream, label, matched, differ, fold=False):
    """Count upstream files the mod ships identical, differing, or not at all. A bytecode cache
    that differs is counted apart: Python rewrites one, with its own folder's path inside, each
    time it runs from a folder other than the one the cache was compiled in. `fold` matches
    names without regard to case, as Windows does (VCRUNTIME140.dll is vcruntime140.dll)."""
    same = absent = rewritten = 0
    diff = []
    folded = {p.lower(): p for p in index} if fold else None
    for rel, sha in upstream.items():
        path = f"{prefix}/{rel}" if prefix else rel
        if folded is not None:
            path = folded.get(path.lower(), path)
        if path not in index:
            absent += 1
        elif index[path] == sha:
            same += 1
            matched.setdefault(path, label)
        elif is_bytecode(path):
            rewritten += 1
        else:
            diff.append(path)
            differ.setdefault(path, label)
    return {"identical": same, "differ": len(diff), "absent": absent, "rewritten": rewritten, "_differ": diff}


def check_interpreter(rt, index, up, build, matched, differ, versions=None):
    if rt.root is None:
        return {"status": "not checked: no interpreter beside this site-packages folder"}
    if rt.system != "windows":
        return {"status": "not checked: only a Windows interpreter can be checked so far"}
    if build is None:
        sha = index.get(f"{rt.root}/BUILD" if rt.root else "BUILD")
        build = build_of(sha) if sha else None
        if build is None:
            mine = {v for p, v in (versions or {}).items()
                    if p.rpartition("/")[0] == (rt.root or "") and DLL.fullmatch(p.rsplit("/", 1)[-1])}
            if len(mine) == 1:
                return check_pyorg(rt, index, up, mine.pop(), matched, differ)
            return {"status": "not checked: no python-build-standalone BUILD file, and no python.org version "
                              "read from its python3XY.dll"}
    names = up.pbs_assets(build)
    pat = re.compile(rf"cpython-{re.escape(rt.pyver)}\.\d+\+{re.escape(build)}-(x86_64|i686|aarch64)-pc-windows-msvc"
                     r"(-shared)?-install_only(_stripped)?\.tar\.gz")
    want = PBS_ARCH.get(rt.platform)
    found = sorted(((m.group(1), n) for n in names if (m := pat.fullmatch(n))),
                   key=lambda a: (a[0] != want, "stripped" in a[1], a[1]))
    candidates = [(arch, n) for arch, n in found if arch == want or rt.platform_assumed]
    if not candidates:
        return {"status": f"not checked: build {build} has no Windows {want} Python {rt.pyver} asset", "build": build}
    best, failed = None, []
    for arch, asset in candidates:
        try:
            files = up.files(f"{PBS}/{build}/{urllib.parse.quote(asset)}", names[asset], lambda d: tar_files(d, 1), "tar1")
        except BundleError as e:
            failed.append(e)
            continue
        m, df = {}, {}
        counts = compare(index, rt.root, files, asset, m, df)
        if best is None or counts["identical"] > best[2]["identical"]:
            best = (arch, asset, counts, m, df)
        if counts["differ"] == 0 and counts["identical"]:
            break
    # A build that was not reached may be the one that matches: unless one already matched cleanly,
    # report the interpreter as not checked rather than name files that differ from the wrong build.
    if best is None or (best[2]["differ"] and any(isinstance(e, Unreachable) for e in failed)):
        cls = Unreachable if any(isinstance(e, Unreachable) for e in failed) else BundleError
        raise cls("; ".join(map(str, failed)))
    arch, asset, counts, m, df = best
    if rt.platform_assumed and counts["identical"]:
        rt.platform = next(p for p, a in PBS_ARCH.items() if a == arch)
        rt.platform_assumed = False
    for k, v in m.items():
        matched.setdefault(k, v)
    for k, v in df.items():
        if k not in matched:
            differ.setdefault(k, v)
    return {"status": "checked", "build": build, "asset": asset, **counts,
            **({"failed": [str(e) for e in failed]} if failed else {})}


def check_pyorg(rt, index, up, version, matched, differ):
    """Compare a Windows Python with python.org's embeddable package of its version. The
    package holds the interpreter, its extension modules and their libraries flat in one folder,
    as PyInstaller lays them out; its standard library is a zip PyInstaller does not copy, so a
    frozen app's base_library.zip, and the C runtime files PyInstaller takes from the build
    machine, are left over and named."""
    assets = up.pyorg_assets(version)
    want = PYORG_ARCH.get(rt.platform)
    found = sorted(((m.group(1), n) for n in assets if (m := re.search(r"-embed-(amd64|win32|arm64)\.zip$", n))),
                   key=lambda a: (a[0] != want, a[1]))
    candidates = [(arch, n) for arch, n in found if arch == want or rt.platform_assumed]
    if not candidates:
        return {"status": f"not checked: python.org lists no {want} embeddable package of {version}"}
    best, failed = None, []
    for arch, name in candidates:
        url, sha256, md5, size = assets[name]
        try:
            files = up.files(url, sha256, zip_files, "zip", size=size, md5=md5)
        except BundleError as e:
            failed.append(e)
            continue
        m, df = {}, {}
        counts = compare(index, rt.root, files, name, m, df, fold=True)
        if best is None or counts["identical"] > best[2]["identical"]:
            best = (arch, name, counts, m, df)
        if counts["differ"] == 0 and counts["identical"]:
            break
    if best is None or (best[2]["differ"] and any(isinstance(e, Unreachable) for e in failed)):
        cls = Unreachable if any(isinstance(e, Unreachable) for e in failed) else BundleError
        raise cls("; ".join(map(str, failed)))
    arch, name, counts, m, df = best
    if rt.platform_assumed and counts["identical"]:
        rt.platform = next(p for p, a in PYORG_ARCH.items() if a == arch)
        rt.platform_assumed = False
    for k, v in m.items():
        matched.setdefault(k, v)
    for k, v in df.items():
        if k not in matched:
            differ.setdefault(k, v)
    return {"status": "checked", "source": "python.org", "version": version, "asset": name, **counts,
            **({"failed": [str(e) for e in failed]} if failed else {})}


def sdist_files(raw, site, index):
    """The sdist's files that a build from source put in site: its packages and modules, from its
    top folder or from src/ or lib/, and not its tests, docs or build scripts."""
    out = {}
    for path, sha in raw.items():
        for pre in ("", "src/", "lib/"):
            if not path.startswith(pre):
                continue
            cand = path[len(pre):]
            top = cand.split("/", 1)[0]
            if top.split(".", 1)[0] in NOT_INSTALLED or ("/" not in cand and not cand.endswith((".py", ".pyi"))):
                continue
            if f"{site}/{cand}" in index:
                out[cand] = sha
                break
    return out


def check_package(rt, index, up, name, version, matched, differ):
    def result(status, **kw):
        return {"name": name, "version": version, "status": status, **kw}

    try:
        rel = up.release(name, version)
    except NotFound:
        return result("not on PyPI")
    except Unreachable as e:
        return result(f"not checked: {e}", retry=True)
    except BundleError as e:
        return result(f"not checked: {e}")
    urls = rel.get("urls") or []
    wheels = [u for u in urls if u.get("packagetype") == "bdist_wheel" and u.get("filename", "").endswith(".whl")]
    fits = sorted(((r, u) for u in wheels if (r := wheel_rank(u["filename"], rt.pyver, rt.platform)) is not None),
                  key=lambda w: w[0], reverse=True)
    try:
        if fits:
            u = fits[0][1]
            files = up.files(u["url"], u.get("digests", {}).get("sha256"), wheel_files, "wheel", u.get("size"))
            label = u["filename"]
        elif wheels and rt.platform is None:
            return result("not checked: PyPI has only wheels for named platforms, and this runtime's platform is unknown")
        else:
            sdist = next((u for u in urls if u.get("packagetype") == "sdist"), None)
            if sdist is None:
                return result("not checked: PyPI has no wheel for this runtime and no sdist")
            raw = up.files(sdist["url"], sdist.get("digests", {}).get("sha256"), lambda d: tar_files(d, 1), "tar1", sdist.get("size"))
            files, label = sdist_files(raw, rt.site, index), sdist["filename"]
    except Unreachable as e:
        return result(f"not checked: {e}", retry=True)
    except BundleError as e:
        return result(f"not checked: {e}")
    return result("checked", source=label, **compare(index, rt.site, files, label, matched, differ))


def check_ucrt(rt, index, up, versions, matched, differ):
    """Compare the Universal C Runtime files beside a Windows interpreter (ucrtbase.dll and its
    api-ms-win-*.dll forwarders) with the Windows SDK release their ucrtbase.dll names, as
    Microsoft published it on NuGet. A copy taken from a Windows install rather than the SDK
    carries Windows' own build number, which names no SDK package, and is left to the report."""
    if rt.root is None or rt.system != "windows":
        return None
    prefix = f"{rt.root}/" if rt.root else ""
    here = {p.lower(): p for p in index if p.startswith(prefix) and "/" not in p[len(prefix):]
            and UCRT.fullmatch(p[len(prefix):]) and p not in matched}
    if not here:
        return None
    base = here.get(f"{prefix}{UCRT_BASE}".lower())
    version = (versions or {}).get(base) if base else None
    if version is None:
        return {"status": "not checked: no Windows SDK version read from its ucrtbase.dll", "files": len(here)}
    url, sha512, size = up.sdk_package(version)
    files = up.files(url, None, ucrt_files, "ucrt", size=size, sha512=sha512)
    want = UCRT_ARCH.get(rt.platform, "x64")
    arches = sorted({k.split("/", 1)[0] for k in files}, key=lambda a: (a != want, a))
    if not rt.platform_assumed:
        arches = [a for a in arches if a == want]
    best = None
    for arch in arches:
        upstream = {k.split("/", 1)[1]: v for k, v in files.items() if k.startswith(f"{arch}/")}
        # Only what the mod ships, under its own letter case.
        shipped = {here[k][len(prefix):]: v for n, v in upstream.items() if (k := f"{prefix}{n}".lower()) in here}
        m, df = {}, {}
        counts = compare(index, rt.root, shipped, f"{SDK_PACKAGE} {version} {arch}", m, df)
        if best is None or counts["identical"] > best[1]["identical"]:
            best = (arch, counts, m, df)
    if best is None:
        return {"status": f"not checked: {SDK_PACKAGE} {version} holds no {want} UCRT", "files": len(here)}
    arch, counts, m, df = best
    for k, v in m.items():
        matched.setdefault(k, v)
    for k, v in df.items():
        if k not in matched:
            differ.setdefault(k, v)
    return {"status": "checked", "source": "Windows SDK", "package": f"{SDK_PACKAGE} {version}", "arch": arch,
            "files": len(here), **counts}


def runtime_version(rt):
    """The exact version of a runtime whose interpreter was compared, from python.org's
    embeddable package or python-build-standalone's asset name."""
    it = rt.report.get("interpreter", {})
    if it.get("status") != "checked":
        return None
    if it.get("version"):
        return it["version"]
    m = re.match(r"cpython-(\d+\.\d+\.\d+)\+", it.get("asset") or "")
    return m.group(1) if m else None


def pyz_runtimes(runtimes, libraries):
    """{PYZ path: runtime index}: each PYZ archive goes to the runtime inside its app's archive
    (a one-file build) or holding the app (an old one-folder build), else to the one in a folder
    beside the app (_internal/, or the folder a build names), the one whose Python built its
    modules first."""
    out = {}
    for path, lib in (libraries or {}).items():
        if lib.get("kind") != "pyz":
            continue
        i = owner(path, runtimes)
        if i is None or runtimes[i].root is None:
            app = path.rsplit("/", 1)[0]
            beside = app.rsplit("/", 1)[0] if "/" in app else ""
            near = [j for j, rt in enumerate(runtimes)
                    if rt.root and (rt.root.rsplit("/", 1)[0] if "/" in rt.root else "") == beside]
            minors = Counter(m.get("minor") for m in lib["modules"].values() if "minor" in m)
            pyver = f"3.{minors.most_common(1)[0][0]}" if minors else None
            near.sort(key=lambda j: runtimes[j].pyver != pyver)
            i = near[0] if near else None
        if i is not None:
            out[path] = i
    return out


def check_library(rt, index, up, libraries, matched, differ, pyz=()):
    """Compare each base_library.zip beside a runtime's interpreter, and each PYZ archive of an app
    it runs (`pyz`, from pyz_runtimes), module by module with CPython's standard library of the
    interpreter's version (read_libraries, pycode.py). A zip is identical when every module is; a
    module that differs, or a zip's that is in no standard library or was built for another
    Python, is named on its own, under its archive's path. A PYZ member with no standard library
    name is the app's own and only counted."""
    if rt.root is None:
        return None
    prefix = f"{rt.root}/" if rt.root else ""
    here = sorted(p for p in index if p.startswith(prefix) and p[len(prefix):].lower() == LIBRARY)
    here += sorted(pyz)
    if not here:
        return None
    version = runtime_version(rt)
    if version is None:
        return {"status": "not checked: the interpreter's exact version is not known", "files": len(here)}
    libraries = libraries or {}
    unread = [p for p in here if p not in libraries]
    if len(unread) == len(here):
        return {"status": "not checked: its modules were not read while the download was at hand", "files": len(here)}
    ref = up.stdlib_bytecode(version)
    used, minor = ref["version"], int(version.split(".")[1])
    known = set().union(*ref["levels"].values())
    report = {"status": "checked", "source": f"CPython {version} source from python.org", "compiler": used,
              "files": len(here), "libraries": [{"path": p, "status": "modules not read"} for p in unread]}
    for path in (p for p in here if p not in unread):
        lib = libraries[path]
        kind, mods = lib.get("kind", "zip"), lib["modules"]
        if kind == "pyz":
            # "a.b.pyc" is a/b.pyc or the package a/b/__init__.pyc, whichever the library has.
            names = {}
            for rel in mods:
                stem = rel[:-4].replace(".", "/")
                names[rel] = next((c for c in (f"{stem}.pyc", f"{stem}/__init__.pyc") if c in known), None)
        else:
            names = {rel: rel for rel in mods}
        compared = {rel: ref_rel for rel, ref_rel in names.items() if ref_rel is not None or kind == "zip"}
        # PyInstaller compiles at its build's optimisation level: the level most modules match.
        level = max(sorted(ref["levels"]), key=lambda lv: sum(
            ref["levels"][lv].get(ref_rel, [None])[0] == mods[rel].get("full") for rel, ref_rel in compared.items()))
        table = ref["levels"][level]
        same = compiler = 0
        diff, bad = [], []
        for rel, ref_rel in sorted(compared.items()):
            m, want = mods[rel], table.get(ref_rel)
            if "error" in m:
                bad.append(rel)
            elif m["minor"] != minor or want is None:
                diff.append(rel)
            elif m["full"] == want[0]:
                same += 1
            elif m["shape"] == want[1] and used != version:
                compiler += 1
            else:
                diff.append(rel)
        label = f"CPython {version} standard library, compiled by {used} at optimisation level {level}"
        keys = [f"{path}/{rel}" for rel in diff]
        if kind == "zip" and diff:
            keys.insert(0, path)
        for key in keys:
            differ.setdefault(key, label)
        if kind == "zip" and mods and not diff and not bad:
            matched.setdefault(path, label)
        one = {"path": path, "kind": kind, "optimize": int(level), "modules": len(compared), "identical": same,
               "compiler_only": compiler, "differ": diff[:200], "unread": bad[:200]}
        if kind == "pyz":
            one["own"] = len(mods) - len(compared)
        if lib.get("left_out"):
            one["left_out"] = lib["left_out"]
        report["libraries"].append(one)
    return report


def kind_of(path, rt, index):
    name = path.rsplit("/", 1)[-1]
    if is_bytecode(path):
        return "bytecode"
    build = rt.report.get("interpreter", {}).get("build")
    if index[path] in (EMPTY_SHA1, UV_MARKER_SHA1) or (
            build and path == (f"{rt.root}/BUILD" if rt.root else "BUILD")
            and index[path] in (hashlib.sha1(build.encode()).hexdigest(), hashlib.sha1(f"{build}\n".encode()).hexdigest())):
        return "marker"
    if STARTUP.fullmatch(name):
        return "startup"
    if rt.site and path.startswith(rt.site + "/"):
        parts = path[len(rt.site) + 1:].split("/")
        if re.search(r"\.(dist|egg)-info$", parts[0]):
            return "installer" if len(parts) == 1 or RECORD_NAMES.fullmatch(name) else "other"
        if parts[0] in ("bin", "Scripts") and len(parts) == 2 and (name.lower().endswith(".exe") or "." not in name):
            return "launcher"
        return "other"
    if rt.report.get("interpreter", {}).get("status") != "checked":
        return "runtime"
    return "other"


def bytecode_headers(headers, index):
    """Sort __pycache__ caches by how Python treats them, from each one's 16-byte header (PEP 552).

    A timestamp or checked-hash cache is used only while it agrees with its .py, and a cache with
    no .py beside it is never imported; an unchecked-hash cache runs its own code whatever its
    .py says."""
    out = {"read": len(headers), "timestamp": 0, "checked_hash": 0, "unchecked_hash": [], "no_source": [], "unreadable": []}
    for path, head in sorted(headers.items()):
        if len(head) < 16 or head[2:4] != b"\r\n":
            out["unreadable"].append(path)
            continue
        folder, _, name = f"/{path}".rpartition("/__pycache__/")
        source = f"{folder[1:]}/{name.split('.')[0]}.py" if folder else f"{name.split('.')[0]}.py"
        if source not in index:
            out["no_source"].append(path)
            continue
        flags = int.from_bytes(head[4:8], "little")
        if flags & 1 and not flags & 2:
            out["unchecked_hash"].append(path)
        elif flags & 1:
            out["checked_hash"] += 1
        else:
            out["timestamp"] += 1
    return out


def where(root, site):
    if root is None:
        return site
    return root or "the mod's top folder"


def check(files, get=None, cache=None, build=None, log=lambda msg: None, bytecode=None, deadline=None,
          versions=None, libraries=None, compiler=None):
    """Compare each bundled runtime with upstream. `bytecode`, given, returns the first 16 bytes
    of those listed .pyc files it can read, so the caches no archive holds can be sorted by their
    headers. `versions` gives {path: version} for each python3XY.dll whose version was read
    (dll_versions), `libraries` the modules of each base_library.zip (read_libraries). Past
    `deadline` (time.monotonic()) no more archives are fetched."""
    index = manifest_index(files)
    up = Upstream(get or get_bytes, cache, deadline, compiler)
    runtimes = find_runtimes(index)
    pyz = pyz_runtimes(runtimes, libraries)
    mine, outside = [[] for _ in runtimes], 0
    for p in index:
        i = owner(p, runtimes)
        if i is None:
            outside += 1
        else:
            mine[i].append(p)
    for n, (rt, paths) in enumerate(zip(runtimes, mine, strict=True)):
        matched, differ = {}, {}
        log(f"runtime {where(rt.root, rt.site)}: Python {rt.pyver or '?'} {rt.platform or ''}")
        try:
            rt.report["interpreter"] = check_interpreter(rt, index, up, build, matched, differ, versions)
        except Unreachable as e:
            rt.report["interpreter"] = {"status": f"not checked: {e}", "retry": True}
        except BundleError as e:
            rt.report["interpreter"] = {"status": f"not checked: {e}"}
        try:
            ucrt = check_ucrt(rt, index, up, versions, matched, differ)
        except Unreachable as e:
            ucrt = {"status": f"not checked: {e}", "retry": True}
        except BundleError as e:
            ucrt = {"status": f"not checked: {e}"}
        if ucrt is not None:
            rt.report["ucrt"] = ucrt
        try:
            library = check_library(rt, index, up, libraries, matched, differ, [p for p, i in pyz.items() if i == n])
        except Unreachable as e:
            library = {"status": f"not checked: {e}", "retry": True}
        except BundleError as e:
            library = {"status": f"not checked: {e}"}
        if library is not None:
            rt.report["library"] = library
        pkgs = []
        for name, version in dists(rt.site, index):
            pkgs.append(check_package(rt, index, up, name, version, matched, differ))
            log(f"  {name} {version}: {pkgs[-1]['status']}")
        differ = {k: v for k, v in differ.items() if k not in matched}  # one archive's copy is enough
        for part in (rt.report["interpreter"], rt.report.get("ucrt", {}), *pkgs):
            diffs = part.pop("_differ", None)
            if diffs is not None:
                part["differ"] = sum(k in differ for k in diffs)
                part["matched_elsewhere"] = sum(k in matched for k in diffs)
        left = {}
        for p in paths:
            if p not in matched and p not in differ:
                left.setdefault(kind_of(p, rt, index), []).append(p)
        if bytecode and left.get("bytecode"):
            rt.report["bytecode"] = dict(bytecode_headers(bytecode(left["bytecode"]), index), asked=len(left["bytecode"]))
        rt.report.update(root=rt.root, site=rt.site, pyver=rt.pyver, platform=rt.platform,
                         platform_assumed=rt.platform_assumed, packages=pkgs, files=len(paths),
                         identical=len(matched), differ=sorted(differ),
                         unaccounted={k: sorted(v) for k, v in left.items()})
    return {"runtimes": [rt.report for rt in runtimes], "outside": outside}


KINDS = {
    "startup": "startup files no upstream archive put there (*.pth, *._pth, sitecustomize.py, usercustomize.py): "
               "Python reads these when it starts",
    "other": "files no upstream archive put there",
    "bytecode": "bytecode caches (__pycache__/*.pyc) no archive holds as-is: Python writes these",
    "installer": "package records in *.dist-info written by the installer or a build from source",
    "launcher": "console-script launchers in bin/ or Scripts/: generated per install",
    "marker": "markers harmless by content: empty files, uv's EXTERNALLY-MANAGED text, the BUILD date",
    "runtime": "interpreter and standard library files, not checked",
}
LISTED = ("startup", "other")  # named one by one in the report


def complete(rt):
    """Whether every archive this runtime's check needed was reached in time."""
    return (not rt["interpreter"].get("retry") and not rt.get("ucrt", {}).get("retry")
            and not rt.get("library", {}).get("retry") and not any(p.get("retry") for p in rt["packages"]))


def problems(report, index):
    """{path: [what, sha1]} for each file the check holds against the bundle: one that differs from
    upstream, a startup file or a cache that runs without its .py, and, when every archive was
    reached, any other file no upstream archive put there. Without that last condition a package
    that was never compared would have its files reported."""
    out = {}
    for rt in report["runtimes"]:
        for p in rt["differ"]:
            out[p] = ["differs from upstream", index.get(p)]
        for p in rt["unaccounted"].get("startup", []):
            out[p] = ["startup file from no upstream archive", index.get(p)]
        for p in rt.get("bytecode", {}).get("unchecked_hash", []):
            out[p] = ["cache that runs without checking its .py", index.get(p)]
        if complete(rt):
            for p in rt["unaccounted"].get("other", []):
                out[p] = ["from no upstream archive", index.get(p)]
    return out


def counts(rt):
    """(identical, differ, from no upstream archive, counted apart) for one runtime's report."""
    left = rt["unaccounted"]
    listed = sum(len(left.get(k, [])) for k in LISTED)
    return rt["identical"], len(rt["differ"]), listed, sum(len(v) for v in left.values()) - listed


def render(item, hcontent, report, sizes, limit=40):
    lines = [f"bundle check: {item} {hcontent}"]
    if not report["runtimes"]:
        lines.append("no bundled Python (no interpreter or site-packages folder in the manifest)")
    for rt in report["runtimes"]:
        platform = (rt["platform"] or "(platform unknown)") + (" (assumed)" if rt.get("platform_assumed") else "")
        lines.append(f"\nPython {rt['pyver'] or '?'} {platform} at {where(rt['root'], rt['site'])}: {rt['files']} files")
        it = rt["interpreter"]
        if it["status"] == "checked":
            lines.append(f"  interpreter and standard library: {it['asset']}: {it['identical']} identical, "
                         f"{it['differ']} differ, {it['rewritten']} bytecode caches rewritten, {it['absent']} not shipped")
            for failure in it.get("failed", []):
                lines.append(f"    not compared: {failure}")
        else:
            lines.append(f"  interpreter and standard library: {it['status']}")
        uc = rt.get("ucrt")
        if uc and uc["status"] == "checked":
            lines.append(f"  C runtime ({uc['files']} files): {uc['package']} {uc['arch']}: {uc['identical']} identical, "
                         f"{uc['differ']} differ")
        elif uc:
            lines.append(f"  C runtime ({uc['files']} files): {uc['status']}")
        lib = rt.get("library")
        if lib and lib["status"] == "checked":
            for one in lib["libraries"]:
                if "modules" not in one:
                    lines.append(f"  {one['path']}: {one['status']}")
                    continue
                what = (f"{one['modules']} standard library modules of {one['modules'] + one['own']}"
                        if one.get("kind") == "pyz" else f"{one['modules']} modules")
                lines.append(f"  {one['path']}: {what} against {lib['source']}, compiled by "
                             f"{lib['compiler']} at level {one['optimize']}: {one['identical']} identical, "
                             f"{one['compiler_only']} differ in instructions alone (compiler), {len(one['differ'])} differ, "
                             f"{len(one['unread'])} not read" + (f", {one['left_out']} past the limit, not read"
                                                                 if one.get("left_out") else ""))
        elif lib:
            lines.append(f"  PyInstaller standard library ({lib['files']} archives): {lib['status']}")
        if rt["site"] is None:
            lines.append("  packages: no site-packages folder")
        else:
            ok = [p for p in rt["packages"] if p["status"] == "checked"]
            lines.append(f"  packages: {len(rt['packages'])} installed, {len(ok)} compared "
                         f"({sum(p['source'].endswith('.whl') for p in ok)} with a wheel, "
                         f"{sum(not p['source'].endswith('.whl') for p in ok)} with an sdist)")
        for p in rt["packages"]:
            if p["status"] != "checked":
                lines.append(f"    {p['name']} {p['version']}: {p['status']}")
            elif p["differ"]:
                lines.append(f"    {p['name']} {p['version']}: {p['differ']} of {p['identical'] + p['differ']} files differ from {p['source']}")
        same, diff, listed, apart = counts(rt)
        lines.append(f"  {same} files identical to upstream, {diff} differ, {listed} from no upstream archive, "
                     f"{apart} counted apart")
        for path in rt["differ"][:limit]:
            lines.append(f"    differs: {path} ({sizes.get(path, 0):,} bytes)")
        if len(rt["differ"]) > limit:
            lines.append(f"    and {len(rt['differ']) - limit} more")
        for kind, what in KINDS.items():
            paths = rt["unaccounted"].get(kind)
            if not paths:
                continue
            lines.append(f"    {len(paths)} {what}, {sum(sizes.get(p, 0) for p in paths):,} bytes")
            if kind in LISTED:
                for path in paths[:limit]:
                    lines.append(f"      {path} ({sizes.get(path, 0):,} bytes)")
                if len(paths) > limit:
                    lines.append(f"      and {len(paths) - limit} more")
        bc = rt.get("bytecode")
        if bc:
            lines.append(f"  bytecode caches read: {bc['read']}: {bc['timestamp']} checked against their .py by timestamp, "
                         f"{bc['checked_hash']} by hash, {len(bc['unchecked_hash'])} run without checking it, "
                         f"{len(bc['no_source'])} with no .py (never imported), {len(bc['unreadable'])} unreadable")
            for path in (bc["unchecked_hash"] + bc["unreadable"])[:limit]:
                lines.append(f"    look at: {path}")
    lines.append(f"\n{report['outside']} files outside the runtime (the mod's own; not checked here)")
    return "\n".join(lines)

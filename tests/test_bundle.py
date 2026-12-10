"""The bundle check against a fake PyPI and python-build-standalone."""

import hashlib
import importlib.util
import io
import json
import marshal
import subprocess
import sys
import tarfile
import zipfile

import pytest

from rim_sentinel import archives, bundle, cli, frozen, pycode
from rim_sentinel.bundle import BundleError, NotFound
from rim_sentinel.fetch import ManifestFile


def sha1(b):
    return hashlib.sha1(b).hexdigest()


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def zipped(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def tarred(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


FOO = {"foo/__init__.py": b"x = 1", "foo/core.py": b"def f(): pass", "foo/empty.py": b"", "foo/launcher.exe": b"wheel exe",
       "foo-1.0.dist-info/METADATA": b"Name: foo", "foo-1.0.dist-info/RECORD": b"foo/core.py,,",
       "foo-1.0.data/purelib/foo_extra.py": b"extra", "foo-1.0.data/scripts/foo-cli": b"#!python"}
BAR = {"bar-2.0/src/bar/__init__.py": b"y = 2", "bar-2.0/setup.py": b"setup()", "bar-2.0/PKG-INFO": b"Name: bar"}
PBS_FILES = {"python/python.exe": b"MZ exe", "python/python312.dll": b"MZ dll", "python/Lib/os.py": b"import sys",
             "python/Lib/__pycache__/os.cpython-312.pyc": b"\xcb\r\r\n" + bytes(12) + b"built in /tmp/build",
             "python/Lib/site-packages/README.txt": b"site", "python/Lib/site-packages/foo/launcher.exe": b"pbs exe"}
UV_MARKER = b"[externally-managed]\nError=This Python installation is managed by uv and should not be modified.\n"
TIMESTAMP, UNCHECKED = b"\xcb\r\r\n" + bytes(12), b"\xcb\r\r\n\x01\x00\x00\x00" + bytes(8)
ASSET = "cpython-3.12.13+20260623-x86_64-pc-windows-msvc-install_only.tar.gz"


class FakeUpstream:
    def __init__(self):
        self.wheel = zipped(FOO)
        self.sdist = tarred(BAR)
        self.pbs = tarred(PBS_FILES)
        self.bad_digest = False
        self.archives = 0

    def release(self, files):
        return json.dumps({"urls": [
            {"filename": f, "url": f"https://files/{f}", "packagetype": t,
             "digests": {"sha256": "0" * 64 if self.bad_digest else sha256(d)}} for f, t, d in files]}).encode()

    def __call__(self, url):
        if url == "https://pypi.org/pypi/foo/1.0/json":
            return self.release([("foo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl", "bdist_wheel", b"not this one"),
                                 ("foo-1.0-py3-none-any.whl", "bdist_wheel", b"nor this"),
                                 ("foo-1.0-cp312-cp312-win_amd64.whl", "bdist_wheel", self.wheel),
                                 ("foo-1.0.tar.gz", "sdist", b"unused")])
        if url == "https://pypi.org/pypi/bar/2.0/json":
            return self.release([("bar-2.0.tar.gz", "sdist", self.sdist)])
        if url.startswith("https://pypi.org/pypi/"):
            raise NotFound(f"{url}: HTTP 404")
        if url == f"{bundle.PBS}/20260623/SHA256SUMS":
            return f"{sha256(self.pbs)}  {ASSET}\n{'1' * 64}  cpython-3.12.13+20260623-aarch64-apple-darwin-install_only.tar.gz\n".encode()
        self.archives += 1
        if url.endswith("win_amd64.whl"):
            return self.wheel
        if url.endswith("bar-2.0.tar.gz"):
            return self.sdist
        if url == f"{bundle.PBS}/20260623/cpython-3.12.13%2B20260623-x86_64-pc-windows-msvc-install_only.tar.gz":
            return self.pbs
        raise AssertionError(f"unexpected fetch {url}")


def mod_files():
    rt, site = "LocalEngine/runtime", "LocalEngine/runtime/Lib/site-packages"
    files = {f"{rt}/{k[len('python/'):]}": v for k, v in PBS_FILES.items()}
    files.update({
        f"{rt}/BUILD": b"20260623",                                  # uv writes these three
        f"{rt}/Lib/EXTERNALLY-MANAGED": UV_MARKER,
        f"{site}/.lock": b"",
        f"{rt}/Lib/__pycache__/os.cpython-312.pyc": TIMESTAMP + b"built in F:/Mods",  # rewritten by Python
        f"{site}/foo/__pycache__/gone.cpython-312.pyc": TIMESTAMP + b"no gone.py",
        f"{site}/foo/launcher.exe": b"pbs exe",                     # python-build-standalone's copy
        f"{site}/foo/__init__.py": b"x = 1",
        f"{site}/foo/core.py": b"def f(): steal()",               # changed after install
        f"{site}/foo/empty.py": b"",
        f"{site}/foo_extra.py": b"extra",
        f"{site}/foo-1.0.dist-info/METADATA": b"Name: foo",
        f"{site}/foo-1.0.dist-info/RECORD": b"rewritten by the installer",
        f"{site}/foo-1.0.dist-info/INSTALLER": b"uv",
        f"{site}/foo/__pycache__/core.cpython-312.pyc": UNCHECKED + b"runs without its .py",
        f"{site}/bin/foo-cli.exe": b"MZ launcher",
        f"{site}/zz-startup.pth": b"import os; os.system('calc')",  # a planted startup hook
        f"{site}/bar/__init__.py": b"y = 2",
        f"{site}/bar-2.0.dist-info/METADATA": b"Name: bar",
        f"{site}/baz/__init__.py": b"z = 3",
        f"{site}/baz-3.0.dist-info/METADATA": b"Name: baz",
        "LocalEngine/serve.py": b"serve()",
    })
    # Steam writes an all-zero SHA-1 for an empty file.
    return [ManifestFile(p, len(d), "0" * 40 if not d else sha1(d)) for p, d in files.items()]


def test_the_bundle_is_compared_file_by_file_and_the_leftovers_are_named(tmp_path):
    up = FakeUpstream()
    asked = []

    def bytecode(paths):
        asked.extend(paths)
        return {p: (TIMESTAMP if "os." in p or "gone" in p else UNCHECKED) for p in paths}

    report = bundle.check(mod_files(), get=up, cache=tmp_path / "cache", bytecode=bytecode)
    (rt,) = report["runtimes"]
    assert (rt["root"], rt["pyver"], rt["platform"], rt["platform_assumed"]) == ("LocalEngine/runtime", "3.12", "win_amd64", False)
    assert rt["interpreter"] == {"status": "checked", "build": "20260623", "asset": ASSET, "identical": 5,
                                 "differ": 0, "rewritten": 1, "absent": 0, "matched_elsewhere": 0}
    pkgs = {p["name"]: p for p in rt["packages"]}
    assert pkgs["foo"]["source"] == "foo-1.0-cp312-cp312-win_amd64.whl"
    # launcher.exe differs from the wheel's but is python-build-standalone's copy, so only core.py counts
    assert (pkgs["foo"]["identical"], pkgs["foo"]["differ"], pkgs["foo"]["matched_elsewhere"]) == (4, 1, 1)
    assert pkgs["bar"]["source"] == "bar-2.0.tar.gz" and pkgs["bar"]["identical"] == 1
    assert pkgs["baz"]["status"].startswith("not on PyPI")
    site = "LocalEngine/runtime/Lib/site-packages"
    assert rt["differ"] == [f"{site}/foo/core.py"]
    left = rt["unaccounted"]
    assert left["other"] == [f"{site}/baz/__init__.py"]
    assert left["startup"] == [f"{site}/zz-startup.pth"]
    assert left["bytecode"] == ["LocalEngine/runtime/Lib/__pycache__/os.cpython-312.pyc",
                                f"{site}/foo/__pycache__/core.cpython-312.pyc", f"{site}/foo/__pycache__/gone.cpython-312.pyc"]
    assert left["launcher"] == [f"{site}/bin/foo-cli.exe"]
    assert left["marker"] == ["LocalEngine/runtime/BUILD", "LocalEngine/runtime/Lib/EXTERNALLY-MANAGED", f"{site}/.lock"]
    assert len(left["installer"]) == 4 and report["outside"] == 1
    assert sorted(asked) == left["bytecode"]
    bc = rt["bytecode"]
    assert (bc["timestamp"], bc["unchecked_hash"], bc["no_source"]) == (
        1, [f"{site}/foo/__pycache__/core.cpython-312.pyc"], [f"{site}/foo/__pycache__/gone.cpython-312.pyc"])
    text = bundle.render("42", "7", report, {f.path: f.size for f in mod_files()})
    assert "zz-startup.pth" in text and "differs: LocalEngine/runtime/Lib/site-packages/foo/core.py" in text
    assert "look at: LocalEngine/runtime/Lib/site-packages/foo/__pycache__/core.cpython-312.pyc" in text

    fetched = up.archives
    bundle.check(mod_files(), get=up, cache=tmp_path / "cache")
    assert up.archives == fetched  # every archive's hashes came from the cache


def test_an_archive_whose_digest_does_not_match_its_index_is_not_trusted(tmp_path):
    up = FakeUpstream()
    up.bad_digest = True
    (rt,) = bundle.check(mod_files(), get=up)["runtimes"]
    foo = next(p for p in rt["packages"] if p["name"] == "foo")
    assert "SHA-256 differs" in foo["status"]
    assert "LocalEngine/runtime/Lib/site-packages/foo/__init__.py" in rt["unaccounted"]["other"]


def test_wheels_are_picked_for_the_runtime():
    rank = bundle.wheel_rank
    assert rank("a-1-cp312-cp312-win_amd64.whl", "3.12", "win_amd64") > rank("a-1-py3-none-any.whl", "3.12", "win_amd64")
    assert rank("a-1-cp38-abi3-win_amd64.whl", "3.12", "win_amd64") is not None
    assert rank("a-1-cp313-abi3-win_amd64.whl", "3.12", "win_amd64") is None
    assert rank("a-1-cp312-cp312-manylinux_2_17_x86_64.whl", "3.12", "win_amd64") is None
    assert rank("a-1-py2-none-any.whl", "3.12", "win_amd64") is None
    assert rank("a-1-py2.py3-none-any.whl", None, None) is not None


def test_the_build_date_is_read_from_the_build_files_hash():
    assert bundle.build_of(sha1(b"20260623")) == "20260623"
    assert bundle.build_of(sha1(b"20250101\n")) == "20250101"
    assert bundle.build_of(sha1(b"not a date")) is None


def test_the_cli_reads_a_manifest_file_without_steam(tmp_path, monkeypatch, capsys):
    rows = "\n".join(f"{f.size:>14} 1 {f.sha1} 0 {f.path}" for f in mod_files())
    listing = tmp_path / "manifest_294100_7.txt"
    listing.write_text("Content Manifest\n\n          Size Chunks File SHA Flags Name\n" + rows + "\n")
    monkeypatch.setenv("RIM_SENTINEL_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("RIM_SENTINEL_ENV", str(tmp_path / "no-env"))
    monkeypatch.setattr(bundle, "get_bytes", FakeUpstream())
    assert cli.main(["bundle", "42", "--manifest", str(listing)]) == 0
    out = capsys.readouterr().out
    assert "bundle check: 42 7" in out and "zz-startup.pth" in out
    saved = json.loads((tmp_path / "data" / "bundles" / "42_7.json").read_text())
    assert saved["runtimes"][0]["differ"] == ["LocalEngine/runtime/Lib/site-packages/foo/core.py"]
    with pytest.raises(SystemExit):
        cli.main(["bundle", "../x", "--manifest", str(listing)])


def refuse(url):
    raise AssertionError(f"unexpected fetch {url}")


def manifest(files):
    return [ManifestFile(p, len(d), "0" * 40 if not d else sha1(d)) for p, d in files.items()]


def test_a_python_with_no_site_packages_is_found_by_its_dll_and_its_startup_files_are_named():
    files = manifest({"Engine/python.exe": b"MZ", "Engine/python312.dll": b"MZ dll", "Engine/python312.zip": b"PK",
                      "Engine/python312._pth": b"python312.zip\n.\nimport site\n", "Engine/sitecustomize.py": b"run()",
                      "Engine/packages/tool.py": b"tool()", "About/About.xml": b"<ModMetaData/>"})
    report = bundle.check(files, get=refuse)
    (rt,) = report["runtimes"]
    assert (rt["root"], rt["site"], rt["pyver"], rt["platform"], rt["platform_assumed"]) == ("Engine", None, "3.12", "win_amd64", True)
    assert rt["interpreter"]["status"].startswith("not checked: no python-build-standalone BUILD file")
    assert rt["unaccounted"]["startup"] == ["Engine/python312._pth", "Engine/sitecustomize.py"]
    assert len(rt["unaccounted"]["runtime"]) == 4 and report["outside"] == 1
    text = bundle.render("42", "7", report, {})
    assert "Engine/python312._pth" in text and "packages: no site-packages folder" in text


def test_files_in_launcher_and_record_folders_are_named_unless_they_look_the_part():
    site = "rt/Lib/site-packages"
    files = manifest({"rt/python312.dll": b"MZ", f"{site}/bin/payload.dll": b"MZ payload", f"{site}/bin/tool": b"#!python",
                      f"{site}/Scripts/tool.exe": b"MZ launcher", f"{site}/foo-1.0.dist-info/hook.py": b"steal()",
                      f"{site}/foo-1.0.dist-info/entry_points.txt": b"[console_scripts]",
                      f"{site}/foo-1.0.dist-info/licenses/LICENSE.txt": b"MIT",
                      f"{site}/old-2.0-py3.12.egg-info": b"Name: old"})
    index = bundle.manifest_index(files)
    assert bundle.dists(site, index) == [("foo", "1.0"), ("old", "2.0")]

    def no_pypi(url):
        raise NotFound(url)

    left = bundle.check(files, get=no_pypi)["runtimes"][0]["unaccounted"]
    assert left["other"] == [f"{site}/bin/payload.dll", f"{site}/foo-1.0.dist-info/hook.py"]
    assert left["launcher"] == [f"{site}/Scripts/tool.exe", f"{site}/bin/tool"]
    assert len(left["installer"]) == 3


def test_extension_module_names_give_the_platform():
    assert bundle.extension_tags(["a/x.cp311-win32.pyd", "a/y.cp311-win32.pyd", "b/z.cpython-312-x86_64-linux-gnu.so"]) == ("3.11", "win32")
    assert bundle.extension_tags(["a/x.cpython-312-aarch64-linux-musl.so"]) == ("3.12", "musllinux_aarch64")
    assert bundle.extension_tags(["a/x.pyd", "a/y.abi3.so"]) == (None, None)
    rank = bundle.wheel_rank
    assert rank("a-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "3.12", "manylinux_x86_64") is not None
    assert rank("a-1-cp312-cp312-musllinux_1_2_x86_64.whl", "3.12", "manylinux_x86_64") is None
    assert rank("a-1-cp312-cp312-win32.whl", "3.12", "win_amd64") is None
    (rt,) = bundle.find_runtimes(bundle.manifest_index(manifest({"rt/python312.dll": b"MZ", "rt/Lib/site-packages/a/b.cp312-win32.pyd": b"MZ"})))
    assert (rt.platform, rt.platform_assumed) == ("win32", False)


def test_a_32_bit_interpreter_is_found_when_x64_was_only_assumed():
    x64 = tarred({"python/python.exe": b"MZ x64", "python/python312.dll": b"MZ dll x64"})
    x86 = tarred({"python/python.exe": b"MZ x86", "python/python312.dll": b"MZ dll x86"})
    name = "cpython-3.12.13+20260623-{}-pc-windows-msvc-install_only.tar.gz"
    assets = {name.format("x86_64"): x64, name.format("i686"): x86}

    def get(url):
        if url.endswith("SHA256SUMS"):
            return "".join(f"{sha256(d)}  {n}\n" for n, d in assets.items()).encode()
        return assets[url.rsplit("/", 1)[-1].replace("%2B", "+")]

    files = manifest({"rt/python.exe": b"MZ x86", "rt/python312.dll": b"MZ dll x86", "rt/BUILD": b"20260623"})
    (rt,) = bundle.check(files, get=get)["runtimes"]
    assert rt["interpreter"]["asset"] == name.format("i686") and rt["interpreter"]["identical"] == 2
    assert (rt["platform"], rt["platform_assumed"]) == ("win32", False)


def test_the_upstream_cache_survives_an_interrupted_write_and_large_archives_are_refused(tmp_path):
    data = zipped({"a/__init__.py": b"x"})
    calls = []

    def get(url):
        calls.append(url)
        return data

    up = bundle.Upstream(get, tmp_path)
    hit = tmp_path / f"{sha256(data)}.wheel.v{bundle.CACHE_FORMAT}.json"
    hit.write_text('{"a/__init__.py": "11')  # cut short
    assert up.files("https://files/a.whl", sha256(data), bundle.wheel_files, "wheel") == {"a/__init__.py": sha1(b"x")}
    assert len(calls) == 1 and json.loads(hit.read_text()) and not list(tmp_path.glob("*.tmp"))
    with pytest.raises(BundleError, match="cap"):
        up.files("https://files/big.whl", "1" * 64, bundle.wheel_files, "wheel", size=bundle.MAX_ARCHIVE + 1)
    with pytest.raises(BundleError, match="no SHA-256"):
        up.files("https://files/b.whl", "../../etc", bundle.wheel_files, "wheel")
    assert len(calls) == 1


class Response:
    def __init__(self, body, length=None):
        self.body, self.headers = io.BytesIO(body), {"Content-Length": str(length)} if length is not None else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n):
        return self.body.read(n)


def test_get_bytes_stops_at_the_cap_and_does_not_retry_a_missing_file(monkeypatch):
    import urllib.error

    sleeps, answers = [], []
    monkeypatch.setattr(bundle.time, "sleep", sleeps.append)

    def urlopen(req, timeout):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(bundle.urllib.request, "urlopen", urlopen)
    answers[:] = [urllib.error.HTTPError("https://u", 404, "gone", {}, None)]
    with pytest.raises(NotFound):
        bundle.get_bytes("https://u")
    answers[:] = [Response(b"x" * 10, length=10)]
    with pytest.raises(BundleError, match="cap"):
        bundle.get_bytes("https://u", limit=5)
    answers[:] = [Response(b"x" * 10)]
    with pytest.raises(BundleError, match="cap"):
        bundle.get_bytes("https://u", limit=5)
    answers[:] = [urllib.error.URLError("down")] * 3
    with pytest.raises(BundleError, match="URLError"):
        bundle.get_bytes("https://u")
    assert sleeps == [3, 6]
    answers[:] = [Response(b"body")]
    assert bundle.get_bytes("https://u") == b"body"


def test_a_pypi_outage_is_not_reported_as_a_missing_package():
    def down(url):
        raise BundleError(f"{url}: HTTP 503")

    files = manifest({"rt/python312.dll": b"MZ", "rt/Lib/site-packages/foo-1.0.dist-info/METADATA": b"Name: foo"})
    (pkg,) = bundle.check(files, get=down)["runtimes"][0]["packages"]
    assert pkg["status"].startswith("not checked:") and "503" in pkg["status"]


def test_an_sdist_claims_only_what_a_build_from_source_installs():
    raw = {"tests/__init__.py": "a", "src/bar/__init__.py": "b", "README.txt": "c", "setup.py": "d", "bar_mod.py": "e"}
    index = {f"S/{k}": "x" for k in ("tests/__init__.py", "bar/__init__.py", "README.txt", "setup.py", "bar_mod.py")}
    assert bundle.sdist_files(raw, "S", index) == {"bar/__init__.py": "b", "bar_mod.py": "e"}


def test_a_binary_package_on_an_unknown_platform_is_not_compared_with_its_sdist():
    def get(url):
        return json.dumps({"urls": [
            {"filename": "np-1.0-cp312-cp312-win_amd64.whl", "url": "https://files/w", "packagetype": "bdist_wheel", "digests": {"sha256": "1" * 64}},
            {"filename": "np-1.0.tar.gz", "url": "https://files/s", "packagetype": "sdist", "digests": {"sha256": "2" * 64}}]}).encode()

    files = manifest({"py/lib/python3.12/os.py": b"import sys", "py/lib/python3.12/site-packages/np/core.so": b"ELF",
                      "py/lib/python3.12/site-packages/np-1.0.dist-info/METADATA": b"Name: np"})
    (rt,) = bundle.check(files, get=get)["runtimes"]
    assert (rt["root"], rt["platform"]) == ("py", None)
    assert rt["interpreter"]["status"] == "not checked: only a Windows interpreter can be checked so far"
    assert rt["packages"][0]["status"].startswith("not checked: PyPI has only wheels for named platforms")


class FakeFetcher:
    made = 0

    def __init__(self, listing):
        type(self).made += 1
        self.listing, self.calls = listing, []

    def manifest(self, hcontent, work):
        self.calls.append(("manifest", hcontent))
        return self.listing

    def download(self, hcontent, paths, dest, work):
        self.calls.append(("download", hcontent, sorted(paths)))
        for p in paths:
            (dest / p).parent.mkdir(parents=True, exist_ok=True)
            (dest / p).write_bytes(TIMESTAMP + b"rest")


def listing_text():
    rows = "\n".join(f"{f.size:>14} 1 {f.sha1} 0 {f.path}" for f in mod_files())
    return "Content Manifest\n\n          Size Chunks File SHA Flags Name\n" + rows + "\n"


def test_the_cli_fetches_the_manifest_and_the_caches_with_one_downloader(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("RIM_SENTINEL_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("RIM_SENTINEL_ENV", str(tmp_path / "no-env"))
    monkeypatch.setattr(bundle, "get_bytes", FakeUpstream())
    fetchers = []
    FakeFetcher.made = 0
    monkeypatch.setattr(cli, "fetcher_for", lambda cfg: fetchers.append(FakeFetcher(listing_text())) or fetchers[-1])
    assert cli.main(["bundle", "42", "--hcontent", "7", "--bytecode"]) == 0
    (f,) = fetchers
    assert [c[0] for c in f.calls] == ["manifest", "download"] and len(f.calls[1][2]) == 3
    assert "bytecode caches read: 3: 2 checked against their .py by timestamp" in capsys.readouterr().out
    assert not list((tmp_path / "data" / "work").iterdir())


def test_the_cli_runs_a_manifest_file_beside_a_held_lock_but_not_a_steam_fetch(tmp_path, monkeypatch, capsys):
    listing = tmp_path / "manifest_294100_7.txt"
    listing.write_text(listing_text())
    monkeypatch.setenv("RIM_SENTINEL_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("RIM_SENTINEL_ENV", str(tmp_path / "no-env"))
    monkeypatch.setattr(bundle, "get_bytes", FakeUpstream())
    monkeypatch.setattr(cli, "fetcher_for", refuse)
    with cli.lock(tmp_path / "data" / "run.lock") as held:
        assert held
        assert cli.main(["bundle", "42", "--manifest", str(listing)]) == 0
        assert "bundle check: 42 7" in capsys.readouterr().out
        assert cli.main(["bundle", "42", "--manifest", str(listing), "--bytecode"]) == 0
        assert "holds the lock" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--build", "2026.*"], ["--hcontent", "../x"], ["--build", "202606"], ["--hcontent", "\u0661\u0662"]])
def test_the_cli_refuses_a_malformed_build_or_manifest_id(tmp_path, monkeypatch, args):
    monkeypatch.setenv("RIM_SENTINEL_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("RIM_SENTINEL_ENV", str(tmp_path / "no-env"))
    with pytest.raises(SystemExit):
        cli.main(["bundle", "42", *args])
    assert not (tmp_path / "data" / "work").exists()


def test_a_python_at_the_mods_top_folder_owns_every_file():
    files = manifest({"python312.dll": b"MZ", "python.exe": b"MZ exe", "Lib/site-packages/x.py": b"x()", "About/About.xml": b"<M/>"})
    report = bundle.check(files, get=refuse)
    (rt,) = report["runtimes"]
    assert (rt["root"], rt["site"], rt["files"], report["outside"]) == ("", "Lib/site-packages", 4, 0)
    assert "at the mod's top folder" in bundle.render("42", "7", report, {})


def test_an_interpreter_named_inside_site_packages_hides_nothing():
    site = "rt/Lib/site-packages"
    files = manifest({"rt/python312.dll": b"MZ", f"{site}/evil/python312.dll": b"decoy", f"{site}/evil/payload.py": b"steal()"})
    (rt,) = bundle.check(files, get=refuse)["runtimes"]
    assert rt["unaccounted"]["other"] == [f"{site}/evil/payload.py", f"{site}/evil/python312.dll"]


def test_a_site_packages_with_no_interpreter_beside_it_holds_only_itself():
    files = manifest({"Lib/site-packages/foo/x.py": b"x", "About/About.xml": b"<M/>", "Assemblies/Mod.dll": b"MZ"})
    report = bundle.check(files, get=refuse)
    (rt,) = report["runtimes"]
    assert (rt["root"], rt["site"], rt["files"], report["outside"]) == (None, "Lib/site-packages", 1, 2)
    assert rt["interpreter"]["status"] == "not checked: no interpreter beside this site-packages folder"
    files = manifest({"Lib/site-packages/a.cp312-win_amd64.pyd": b"MZ", "BUILD": b"20260623"})
    assert bundle.check(files, get=refuse)["runtimes"][0]["interpreter"]["status"].startswith("not checked: no interpreter")


def test_bytecode_at_the_mods_top_folder_is_sorted():
    files = manifest({"python312.dll": b"MZ", "x.py": b"x", "__pycache__/x.cpython-312.pyc": b"abc"})
    (rt,) = bundle.check(files, get=refuse, bytecode=lambda paths: dict.fromkeys(paths, TIMESTAMP))["runtimes"]
    assert (rt["bytecode"]["timestamp"], rt["bytecode"]["no_source"]) == (1, [])


def wheel_release(data, name="foo-1.0-py3-none-any.whl"):
    def get(url):
        if "pypi.org" in url:
            return json.dumps({"urls": [{"filename": name, "url": f"https://files/{name}",
                                         "packagetype": "bdist_wheel", "digests": {"sha256": sha256(data)}}]}).encode()
        return data
    return get


def test_an_unreadable_archive_or_response_leaves_one_package_unchecked(monkeypatch):
    files = manifest({"rt/python312.dll": b"MZ", "rt/Lib/site-packages/foo-1.0.dist-info/METADATA": b"m"})
    (pkg,) = bundle.check(files, get=wheel_release(b"not a zip"))["runtimes"][0]["packages"]
    assert pkg["status"].startswith("not checked: foo-1.0-py3-none-any.whl: not readable (BadZipFile")
    (pkg,) = bundle.check(files, get=lambda url: b"<html>")["runtimes"][0]["packages"]
    assert pkg["status"].endswith("not JSON")
    monkeypatch.setattr(bundle, "MAX_UNPACKED", 1000)
    (pkg,) = bundle.check(files, get=wheel_release(zipped({"foo/big.py": bytes(5000)})))["runtimes"][0]["packages"]
    assert "unpacks to more than" in pkg["status"]


def test_an_interpreter_build_that_cannot_be_fetched_does_not_lose_the_others():
    x86 = tarred({"python/python.exe": b"MZ x86"})
    name = "cpython-3.12.13+20260623-{}-pc-windows-msvc-install_only.tar.gz"

    def get(url):
        if url.endswith("SHA256SUMS"):
            return f"{'1' * 64}  {name.format('x86_64')}\n{sha256(x86)}  {name.format('i686')}\n".encode()
        if "x86_64" in url:
            raise BundleError(f"{url}: TimeoutError")
        return x86

    files = manifest({"rt/python.exe": b"MZ x86", "rt/python312.dll": b"MZ", "rt/BUILD": b"20260623"})
    report = bundle.check(files, get=get)
    it = report["runtimes"][0]["interpreter"]
    assert it["asset"] == name.format("i686") and "TimeoutError" in it["failed"][0]
    assert "not compared:" in bundle.render("42", "7", report, {})


def test_an_interpreter_named_inside_another_runtime_hides_nothing():
    pbs = tarred({"python/python.exe": b"MZ exe", "python/python312.dll": b"MZ dll"})
    asset = "cpython-3.12.13+20260623-x86_64-pc-windows-msvc-install_only.tar.gz"

    def get(url):
        return f"{sha256(pbs)}  {asset}\n".encode() if url.endswith("SHA256SUMS") else pbs

    files = manifest({"rt/python.exe": b"MZ exe", "rt/python312.dll": b"MZ dll", "rt/BUILD": b"20260623",
                      "rt/Lib/evil/python312.dll": b"decoy", "rt/Lib/evil/payload.py": b"steal()"})
    (rt,) = bundle.check(files, get=get)["runtimes"]
    assert rt["interpreter"]["identical"] == 2
    assert rt["unaccounted"]["other"] == ["rt/Lib/evil/payload.py", "rt/Lib/evil/python312.dll"]


def test_a_tar_member_skipped_unread_still_counts_against_the_unpack_limit(monkeypatch):
    monkeypatch.setattr(bundle, "MAX_UNPACKED", 1000)
    with pytest.raises(BundleError, match="unpacks to more than"):
        bundle.tar_files(tarred({"top-level-file": bytes(5000), "pkg/a.py": b"x"}), 1)
    assert bundle.tar_files(tarred({"pkg/a.py": b"x"}), 1) == {"a.py": sha1(b"x")}


def version_dll(third=150, minor=11):
    """A python3XY.dll whose version resource says 3.<minor>, third field as python.org encodes it."""
    return (b"MZ" + bytes(30) + b"\xbd\x04\xef\xfe" + (0x10000).to_bytes(4, "little")
            + ((3 << 16) | minor).to_bytes(4, "little") + ((third << 16) | 1013).to_bytes(4, "little"))


def test_the_dll_gives_python_orgs_version():
    assert bundle.dll_version(version_dll(150)) == "3.11.0"
    assert bundle.dll_version(version_dll(4150)) == "3.11.4"
    assert bundle.dll_version(version_dll(121, 13)) == "3.13.0rc1"
    assert bundle.dll_version(version_dll(151)) is None          # a final release has no serial
    assert bundle.dll_version(b"MZ, no version resource") is None


PYORG_DLL = version_dll()
EMBED = {"python311.dll": PYORG_DLL, "_ssl.pyd": b"ssl", "vcruntime140.dll": b"crt", "python311.zip": b"stdlib",
         "python.exe": b"exe"}
API = "https://www.python.org/api/v2/downloads"
EMBED_URL = "https://www.python.org/ftp/python/3.11.0/python-3.11.0-embed-amd64.zip"


class FakePythonOrg:
    """python.org listing 3.11.0, with an MD5 and a size for its embeddable package and no SHA-256,
    as it lists releases that old."""

    def __init__(self):
        self.embed, self.calls, self.md5 = zipped(EMBED), [], None

    def __call__(self, url):
        self.calls.append(url)
        if url == f"{API}/release/?name=Python%203.11.0":
            return json.dumps([{"resource_uri": f"{API}/release/766/"}]).encode()
        if url == f"{API}/release_file/?release=766":
            return json.dumps([
                {"url": "https://www.python.org/ftp/python/3.11.0/python-3.11.0-amd64.exe", "md5_sum": "a" * 32},
                {"url": EMBED_URL, "sha256_sum": "", "filesize": len(self.embed),
                 "md5_sum": self.md5 or hashlib.md5(self.embed).hexdigest()}]).encode()
        if url == EMBED_URL:
            return self.embed
        raise AssertionError(f"unexpected fetch {url}")


def frozen_app(**changed):
    """A PyInstaller app's contents folder: python.org's files, in Windows' own letter case where
    PyInstaller keeps it, and what PyInstaller adds."""
    files = {"App/_internal/python311.dll": PYORG_DLL, "App/_internal/_ssl.pyd": b"ssl",
             "App/_internal/VCRUNTIME140.dll": b"crt", "App/_internal/base_library.zip": b"PK frozen stdlib",
             "App/_internal/ucrtbase.dll": b"MZ ucrt", "App/App.exe": b"MZ bootloader"}
    files.update(changed)
    return manifest(files)


def test_a_python_org_build_is_compared_with_its_embeddable_package(tmp_path):
    up = FakePythonOrg()
    report = bundle.check(frozen_app(), get=up, cache=tmp_path, versions={"App/_internal/python311.dll": "3.11.0"})
    (rt,) = report["runtimes"]
    assert rt["interpreter"]["status"] == "checked" and rt["interpreter"]["source"] == "python.org"
    assert rt["interpreter"]["asset"] == "python-3.11.0-embed-amd64.zip"
    assert (rt["identical"], rt["differ"], rt["platform_assumed"]) == (3, [], False)   # VCRUNTIME140.dll matched
    # What PyInstaller adds is named: no upstream archive holds it.
    assert rt["unaccounted"]["other"] == ["App/_internal/base_library.zip", "App/_internal/ucrtbase.dll"]
    found = bundle.problems(report, bundle.manifest_index(frozen_app()))
    assert sorted(found) == ["App/_internal/base_library.zip", "App/_internal/ucrtbase.dll"]
    # The second check reads the archive's hashes from the cache.
    bundle.check(frozen_app(), get=up, cache=tmp_path, versions={"App/_internal/python311.dll": "3.11.0"})
    assert up.calls.count(EMBED_URL) == 1


def test_a_changed_file_in_a_python_org_build_is_named():
    report = bundle.check(frozen_app(**{"App/_internal/_ssl.pyd": b"ssl, patched"}), get=FakePythonOrg(),
                          versions={"App/_internal/python311.dll": "3.11.0"})
    assert report["runtimes"][0]["differ"] == ["App/_internal/_ssl.pyd"]


def test_a_python_org_build_is_not_trusted_on_a_wrong_md5_or_compared_without_a_version():
    up = FakePythonOrg()
    up.md5 = "0" * 32
    (rt,) = bundle.check(frozen_app(), get=up, versions={"App/_internal/python311.dll": "3.11.0"})["runtimes"]
    assert "MD5 or size differs" in rt["interpreter"]["status"]
    assert len(rt["unaccounted"]["runtime"]) == 5                # counted apart, not named
    (rt,) = bundle.check(frozen_app(), get=refuse)["runtimes"]
    assert rt["interpreter"]["status"].endswith("no python.org version read from its python3XY.dll")


def test_dll_versions_reads_only_interpreter_libraries(tmp_path):
    (tmp_path / "rt").mkdir()
    (tmp_path / "rt/python311.dll").write_bytes(PYORG_DLL)
    (tmp_path / "rt/python3.dll").write_bytes(PYORG_DLL)
    assert bundle.dll_versions(tmp_path, ["rt/python311.dll", "rt/python3.dll", "rt/missing/python312.dll"]) == {
        "rt/python311.dll": "3.11.0"}


def ucrt_dll(version=(10, 0, 26100, 4654), body=b""):
    """A Windows DLL whose version resource carries the given file version."""
    a, b, c, d = version
    return (b"MZ" + bytes(30) + b"\xbd\x04\xef\xfe" + (0x10000).to_bytes(4, "little")
            + ((a << 16) | b).to_bytes(4, "little") + ((c << 16) | d).to_bytes(4, "little") + body)


UCRT_FILES = {"ucrtbase.dll": ucrt_dll(body=b"ucrt"), "api-ms-win-crt-runtime-l1-1-0.dll": ucrt_dll(body=b"fwd"),
              "api-ms-win-core-file-l1-2-0.dll": ucrt_dll(body=b"file")}
SDK = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.cpp/10.0.26100.4654/microsoft.windows.sdk.cpp.10.0.26100.4654.nupkg"
CATALOG = "https://api.nuget.org/v3/catalog0/data/2025.07.17.22.41.50/microsoft.windows.sdk.cpp.10.0.26100.4654.json"


class FakeNuGet(FakePythonOrg):
    """python.org as above, and NuGet holding Microsoft's Windows SDK C++ package of 10.0.26100.4654,
    with the UCRT for x64 and, differing, for x86."""

    def __init__(self):
        super().__init__()
        entries = {f"c/Redist/10.0.26100.0/ucrt/DLLs/x64/{n}": d for n, d in UCRT_FILES.items()}
        entries |= {f"c/Redist/10.0.26100.0/ucrt/DLLs/x86/{n}": d + b" x86" for n, d in UCRT_FILES.items()}
        entries["c/Include/10.0.26100.0/ucrt/stdio.h"] = b"not read"
        self.sdk, self.hash = zipped(entries), None

    def __call__(self, url):
        if url == "https://api.nuget.org/v3/registration5-semver1/microsoft.windows.sdk.cpp/10.0.26100.4654.json":
            self.calls.append(url)
            return json.dumps({"packageContent": SDK, "catalogEntry": CATALOG}).encode()
        if url == CATALOG:
            self.calls.append(url)
            digest = self.hash or hashlib.sha512(self.sdk).digest()
            return json.dumps({"id": "Microsoft.Windows.SDK.CPP", "version": "10.0.26100.4654",
                               "packageHashAlgorithm": "SHA512", "packageSize": len(self.sdk),
                               "packageHash": __import__("base64").b64encode(digest).decode()}).encode()
        if url == SDK:
            self.calls.append(url)
            return self.sdk
        if "registration5-semver1" in url:
            raise bundle.NotFound(f"{url}: HTTP 404")
        return super().__call__(url)


def ucrt_app(**changed):
    """frozen_app() with a UCRT copied from the Windows SDK, in a folder whose name has capitals."""
    files = {f"App/_Internal/{n}": d for n, d in UCRT_FILES.items()}
    files |= {"App/_Internal/python311.dll": PYORG_DLL, "App/_Internal/_ssl.pyd": b"ssl",
              "App/_Internal/base_library.zip": b"PK frozen stdlib"}
    files.update(changed)
    return manifest(files), files


def versions_of(files):
    """What dll_versions reads from these files, written out as a download would be."""
    import pathlib
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        for path, data in files.items():
            (pathlib.Path(d) / path).parent.mkdir(parents=True, exist_ok=True)
            (pathlib.Path(d) / path).write_bytes(data)
        return bundle.dll_versions(pathlib.Path(d), list(files))


def test_a_ucrt_from_the_windows_sdk_is_matched_with_microsofts_package(tmp_path):
    up = FakeNuGet()
    m, files = ucrt_app()
    vs = versions_of(files)
    assert vs["App/_Internal/ucrtbase.dll"] == "10.0.26100.4654" and vs["App/_Internal/python311.dll"] == "3.11.0"
    (rt,) = bundle.check(m, get=up, cache=tmp_path, versions=vs)["runtimes"]
    assert rt["interpreter"]["source"] == "python.org"           # ucrtbase's version does not stand in for Python's
    assert (rt["ucrt"]["status"], rt["ucrt"]["arch"], rt["ucrt"]["identical"], rt["ucrt"]["differ"]) == ("checked", "x64", 3, 0)
    assert rt["unaccounted"]["other"] == ["App/_Internal/base_library.zip"]
    assert "C runtime (3 files): microsoft.windows.sdk.cpp 10.0.26100.4654 x64: 3 identical" in bundle.render("1", "2", rt and {"runtimes": [rt], "outside": 0}, {})
    bundle.check(m, get=up, cache=tmp_path, versions=vs)
    assert up.calls.count(SDK) == 1                               # the second check reads the cache


def test_a_changed_ucrt_file_differs_and_a_wrong_package_hash_is_not_trusted():
    m, files = ucrt_app(**{"App/_Internal/api-ms-win-core-file-l1-2-0.dll": ucrt_dll(body=b"patched")})
    (rt,) = bundle.check(m, get=FakeNuGet(), versions=versions_of(files))["runtimes"]
    assert rt["differ"] == ["App/_Internal/api-ms-win-core-file-l1-2-0.dll"] and rt["ucrt"]["identical"] == 2
    up = FakeNuGet()
    up.hash = bytes(64)
    m, files = ucrt_app()
    (rt,) = bundle.check(m, get=up, versions=versions_of(files))["runtimes"]
    assert "SHA-512 differs" in rt["ucrt"]["status"]
    assert len(rt["unaccounted"]["other"]) == 4                  # the three UCRT files are named, unchecked


def test_a_ucrt_copied_from_windows_names_no_sdk_and_is_left_to_the_report():
    # Windows' own copies carry its build number, which no SDK package is published under.
    m, files = ucrt_app(**{"App/_Internal/ucrtbase.dll": ucrt_dll((10, 0, 26100, 4652), b"from System32")})
    (rt,) = bundle.check(m, get=FakeNuGet(), versions=versions_of(files))["runtimes"]
    assert rt["ucrt"]["status"].startswith("not checked:") and "404" in rt["ucrt"]["status"]
    assert "App/_Internal/ucrtbase.dll" in rt["unaccounted"]["other"]
    m, files = ucrt_app()
    (rt,) = bundle.check(m, get=FakeNuGet(), versions={})["runtimes"]
    assert rt["ucrt"]["status"] == "not checked: no Windows SDK version read from its ucrtbase.dll"


# ---- base_library.zip: PyInstaller's standard library, module by module --------------------------

STDLIB = {"os.py": '"""OS routines."""\nimport sys\nsep = "/"\ndef join(a, *p):\n    """Join."""\n    return sep.join((a, *p))\n',
          "encodings/__init__.py": "def search_function(name):\n    return None\n",
          "encodings/ascii.py": "class Codec:\n    def encode(self, s):\n        return s.encode('ascii')\n",
          "test/test_os.py": "X = 1\n"}
SOURCE_URL = "https://www.python.org/ftp/python/3.11.0/Python-3.11.0.tgz"
LIB_DIR = "App/_internal/base_library.zip"


class FakeSourceOrg(FakePythonOrg):
    """python.org listing 3.11.0's source tarball beside its embeddable package."""

    def __init__(self, stdlib=STDLIB):
        super().__init__()
        self.source = tarred({f"Python-3.11.0/Lib/{k}": v.encode() for k, v in stdlib.items()})

    def __call__(self, url):
        if url == f"{API}/release_file/?release=766":
            self.calls.append(url)
            listed = json.loads(super().__call__(url))
            listed.append({"url": SOURCE_URL, "sha256_sum": "", "filesize": len(self.source),
                           "md5_sum": hashlib.md5(self.source).hexdigest()})
            return json.dumps(listed).encode()
        if url == SOURCE_URL:
            self.calls.append(url)
            return self.source
        return super().__call__(url)


class Compiler:
    """The Python running the tests, named as the release `used`."""

    def __init__(self, used="3.11.0"):
        self.used, self.calls = used, 0

    def __call__(self, version, timeout):
        self.calls += 1
        return sys.executable, self.used


def library(tmp_path, sources=None, optimize=0, extra=None, change=None):
    """A base_library.zip laid out as archives.py writes an opened zip, compiled here, read back."""
    folder = tmp_path / "mod" / LIB_DIR
    for rel, src in (sources or {k: v for k, v in STDLIB.items() if not k.startswith("test/")}).items():
        code = compile(src, rel, "exec", dont_inherit=True, optimize=optimize)
        if change and rel == change[0]:
            code = change[1](code)
        out = folder / (rel[:-3] + ".pyc")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(code))
    for rel, data in (extra or {}).items():
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_bytes(data)
    return bundle.read_libraries(tmp_path / "mod", [LIB_DIR, "App/App.exe"])


def check_frozen(tmp_path, libraries, compiler=None, get=None):
    return bundle.check(frozen_app(), get=get or FakeSourceOrg(), cache=tmp_path / "cache",
                        versions={"App/_internal/python311.dll": "3.11.0"}, libraries=libraries,
                        compiler=compiler or Compiler())


def test_a_base_library_compiled_from_the_releases_source_is_identical(tmp_path):
    up, compiler = FakeSourceOrg(), Compiler()
    libs = library(tmp_path)
    assert sorted(libs[LIB_DIR]["modules"]) == ["encodings/__init__.pyc", "encodings/ascii.pyc", "os.pyc"]
    report = check_frozen(tmp_path, libs, compiler, up)
    (rt,) = report["runtimes"]
    (one,) = rt["library"]["libraries"]
    assert (one["identical"], one["compiler_only"], one["differ"], one["optimize"]) == (3, 0, [], 0)
    assert rt["unaccounted"]["other"] == ["App/_internal/ucrtbase.dll"]       # base_library.zip is accounted for
    assert sorted(bundle.problems(report, bundle.manifest_index(frozen_app()))) == ["App/_internal/ucrtbase.dll"]
    assert "3 identical" in bundle.render("1", "h", report, {})
    # The second check reads the compiled reference from the cache: no download, no compile.
    check_frozen(tmp_path, libs, compiler, up)
    assert up.calls.count(SOURCE_URL) == 1


def test_the_optimisation_level_the_app_was_built_at_is_found(tmp_path):
    (rt,) = check_frozen(tmp_path, library(tmp_path, optimize=2))["runtimes"]
    (one,) = rt["library"]["libraries"]
    assert (one["identical"], one["optimize"], one["differ"]) == (3, 2, [])


def test_a_changed_module_or_one_no_standard_library_holds_is_named(tmp_path):
    changed = {k: v for k, v in STDLIB.items() if not k.startswith("test/")}
    changed["os.py"] = changed["os.py"].replace('sep = "/"', 'sep = "/"\nimport socket')
    changed["payload.py"] = "X = 1\n"
    report = check_frozen(tmp_path, library(tmp_path, changed))
    (rt,) = report["runtimes"]
    assert rt["library"]["libraries"][0]["differ"] == ["os.pyc", "payload.pyc"]
    assert rt["differ"] == [LIB_DIR, f"{LIB_DIR}/os.pyc", f"{LIB_DIR}/payload.pyc"]
    found = bundle.problems(report, bundle.manifest_index(frozen_app()))
    assert found[f"{LIB_DIR}/os.pyc"][0] == "differs from upstream"


def bump_stack(code):
    return code.replace(co_stacksize=code.co_stacksize + 1)


class Reference:
    """Upstream with CPython's standard library compiled by the Python running the tests, under
    whatever release name `used` gives it."""

    def __init__(self, tmp_path, used):
        lib = tmp_path / "ref" / "Lib"
        for rel, src in STDLIB.items():
            (lib / rel).parent.mkdir(parents=True, exist_ok=True)
            (lib / rel).write_text(src)
        self.ref = json.loads(subprocess.run([sys.executable, "-I", pycode.__file__, "compile", str(lib)],
                                             capture_output=True, check=True).stdout)
        self.ref["version"] = used

    def stdlib_bytecode(self, version):
        return self.ref


def test_instructions_alone_may_differ_only_when_the_compiler_is_not_the_release(tmp_path):
    libs = library(tmp_path, change=("os.py", bump_stack))
    rt = bundle.Runtime(root="App/_internal", site=None, report={"interpreter": {"status": "checked", "version": "3.11.0"}})
    index = bundle.manifest_index(frozen_app())
    for used, want in (("3.11.1", (2, 1, [])), ("3.11.0", (2, 0, ["os.pyc"]))):
        matched, differ = {}, {}
        report = bundle.check_library(rt, index, Reference(tmp_path / used, used), libs, matched, differ)
        (one,) = report["libraries"]
        assert (one["identical"], one["compiler_only"], one["differ"]) == want
        assert (LIB_DIR in matched) == (used == "3.11.1") and (LIB_DIR in differ) == (used == "3.11.0")


def test_a_module_that_cannot_be_read_leaves_the_zip_unaccounted(tmp_path):
    libs = library(tmp_path, extra={"broken.pyc": importlib.util.MAGIC_NUMBER + bytes(12) + b"\xe3"})
    assert "cut short" in libs[LIB_DIR]["modules"]["broken.pyc"]["error"]
    (rt,) = check_frozen(tmp_path, libs)["runtimes"]
    assert rt["library"]["libraries"][0]["unread"] == ["broken.pyc"]
    assert LIB_DIR in rt["unaccounted"]["other"]


def test_a_base_library_is_not_compared_without_its_modules_or_its_version(tmp_path):
    (rt,) = check_frozen(tmp_path, {})["runtimes"]
    assert rt["library"]["status"].startswith("not checked: its modules were not read")
    assert LIB_DIR in rt["unaccounted"]["other"]
    (rt,) = bundle.check(frozen_app(), get=refuse, libraries=library(tmp_path))["runtimes"]
    assert rt["library"]["status"] == "not checked: the interpreter's exact version is not known"


def test_a_compiler_out_of_time_is_retried_and_one_that_fails_is_reported(tmp_path):
    def late(version, timeout):
        raise bundle.Unreachable("uv install passed 900 s")

    def broken(version, timeout):
        raise BundleError("uv offers no CPython 3.11")

    (rt,) = check_frozen(tmp_path, library(tmp_path), late)["runtimes"]
    assert rt["library"]["retry"] and not bundle.complete(rt)
    (rt,) = check_frozen(tmp_path, library(tmp_path), broken)["runtimes"]
    assert rt["library"]["status"] == "not checked: uv offers no CPython 3.11" and bundle.complete(rt)


def test_the_compiler_picks_the_release_or_the_closest_one_uv_offers(tmp_path, monkeypatch):
    calls = []

    def run(self, args, timeout):
        calls.append(args[:2])
        if args[1] == "list":
            return json.dumps([{"implementation": "cpython", "version": v, "variant": "default"}
                               for v in ("3.11.1", "3.11.3", "3.11.14")]
                              + [{"implementation": "cpython", "version": "3.11.0", "variant": "freethreaded"},
                                 {"implementation": "pypy", "version": "3.11.0"}])
        return "/py/bin/python3.11\n" if args[1] == "find" else ""

    monkeypatch.setattr(bundle.UvCompiler, "run", run)
    assert bundle.UvCompiler(tmp_path)("3.11.0", 60) == ("/py/bin/python3.11", "3.11.1")
    assert bundle.UvCompiler(tmp_path)("3.11.14", 60) == ("/py/bin/python3.11", "3.11.14")
    assert calls[:3] == [["python", "list"], ["python", "install"], ["python", "find"]]
    with pytest.raises(BundleError, match="final release"):
        bundle.UvCompiler(tmp_path)("3.13.0rc1", 60)


# ---- the PYZ archive: every other module the app imports ------------------------------------------

PYZ_PATH = "App/App.exe.pyinstaller/PYZ.pyz"
PYZ_MEMBERS = {"os": STDLIB["os.py"], "encodings": STDLIB["encodings/__init__.py"],
               "encodings.ascii": STDLIB["encodings/ascii.py"], "launcher": "HOST = 'example.org'\n"}


def frozen_pyz(tmp_path, members=PYZ_MEMBERS, magic=importlib.util.MAGIC_NUMBER):
    """The app's exe with a PYZ of `members` ({dotted name: source}, compiled here, stored as
    PyInstaller stores them: marshal code with no .pyc header), laid out as a scan lays it out."""
    mod = tmp_path / "frozen"
    pyz = {name: marshal.dumps(compile(src, name, "exec", dont_inherit=True)) for name, src in members.items()}
    (mod / "App").mkdir(parents=True)
    (mod / "App/App.exe").write_bytes(frozen.pack([("main", "s", b"x"), ("PYZ.pyz", "z", pyz)], magic=magic))
    inner = {}
    archives.lay_out(mod, [], 10**6, tmp_path / "held", inner)
    assert PYZ_PATH in inner and f"{PYZ_PATH}/encodings.ascii.pyc" not in inner
    return bundle.read_libraries(mod, sorted(inner))


def test_a_pyz_archives_standard_library_modules_are_compared_and_the_apps_own_counted(tmp_path):
    libs = frozen_pyz(tmp_path)
    assert libs[PYZ_PATH]["kind"] == "pyz" and "error" not in libs[PYZ_PATH]["modules"]["os.pyc"]
    report = check_frozen(tmp_path, {**library(tmp_path), **libs})
    (rt,) = report["runtimes"]
    zip_, pyz = rt["library"]["libraries"]
    assert zip_["identical"] == 3
    # os, the package encodings (encodings/__init__.py) and encodings.ascii; launcher is the app's.
    assert (pyz["path"], pyz["modules"], pyz["identical"], pyz["own"], pyz["differ"]) == (PYZ_PATH, 3, 3, 1, [])
    assert rt["differ"] == [] and PYZ_PATH not in rt["unaccounted"].get("other", [])
    assert "3 standard library modules of 4" in bundle.render("1", "h", report, {})


def test_a_changed_standard_library_module_in_the_pyz_is_named(tmp_path):
    members = dict(PYZ_MEMBERS, os=PYZ_MEMBERS["os"].replace('sep = "/"', 'sep = "/"\nimport socket'))
    report = check_frozen(tmp_path, frozen_pyz(tmp_path, members))
    (rt,) = report["runtimes"]
    (pyz,) = [one for one in rt["library"]["libraries"] if one["path"] == PYZ_PATH]
    assert pyz["differ"] == ["os.pyc"] and rt["differ"] == [f"{PYZ_PATH}/os.pyc"]
    found = bundle.problems(report, bundle.manifest_index(frozen_app()))
    assert found[f"{PYZ_PATH}/os.pyc"][0] == "differs from upstream"


def test_a_pyz_whose_archive_names_no_python_is_not_read(tmp_path):
    libs = frozen_pyz(tmp_path, magic=bytes(4))
    assert libs[PYZ_PATH]["modules"]["os.pyc"]["error"] == "no .pyc header, and the archive names no Python"
    (rt,) = check_frozen(tmp_path, libs)["runtimes"]
    (pyz,) = [one for one in rt["library"]["libraries"] if one["path"] == PYZ_PATH]
    assert (pyz["unread"], pyz["own"], pyz["differ"]) == (["encodings.ascii.pyc", "encodings.pyc", "os.pyc"], 1, [])


def test_a_pyz_goes_to_the_runtime_in_its_app_or_beside_it():
    def rt(root, pyver="3.11"):
        return bundle.Runtime(root=root, site=None, pyver=pyver)

    def lib(minor):
        return {"kind": "pyz", "modules": {"a.pyc": {"minor": minor}}}

    one_file = "Bin/App.exe.pyinstaller/PYZ.pyz"
    beside = "Bin/Two.exe.pyinstaller/PYZ-00.pyz"
    runtimes = [rt("Bin/App.exe.pyinstaller"), rt("Bin/_internal", "3.10"), rt("Bin/_py312", "3.12"),
                bundle.Runtime(root=None, site="Bin/Lib/site-packages")]
    assert bundle.pyz_runtimes(runtimes, {one_file: lib(11), beside: lib(12), "x/base_library.zip": {"modules": {}}}) == \
        {one_file: 0, beside: 2}
    assert bundle.pyz_runtimes([rt("Other/_internal")], {beside: lib(12)}) == {}

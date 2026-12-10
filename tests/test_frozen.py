"""PyInstaller apps: the archive reader, and laying an app's entries out for the scan."""

import hashlib
import io
import marshal
import zipfile

import pytest

from rim_sentinel import archives, frozen

DLL = b"MZ" + bytes(62)


def app(pyz=None, extra=(), pylib="python311.dll"):
    entries = [("python311.dll", "b", DLL), ("main", "s", b"code naming stratum+tcp://pool"),
               ("pyi-contents-directory _internal", "o", b"")]
    if pyz is not None:
        entries.append(("PYZ.pyz", "z", pyz))
    return frozen.pack(entries + list(extra), pylib)


def files_under(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def lay(tmp_path, files, zips=(), budget=10**6):
    mod = tmp_path / "mod"
    for path, data in files.items():
        (mod / path).parent.mkdir(parents=True, exist_ok=True)
        (mod / path).write_bytes(data)
    inner = {}
    findings, summary = archives.lay_out(mod, list(zips), budget, tmp_path / "held", inner)
    return mod, findings, summary, inner


def test_an_archive_is_read_back_as_packed():
    data = app({"launcher": b"socket code", "pkg.mod": b"more"})
    pos = frozen.find(data)
    assert pos > 0 and frozen.python_library(data, pos) == "python311.dll"
    got = {e.name: (e.kind, e.data) for e in frozen.entries(data, pos)}
    assert got["python311.dll"] == ("b", DLL) and got["main"][1].startswith(b"code naming")
    members = frozen.pyz_members(got["PYZ.pyz"][1])
    assert [(n, d) for n, _, d, _ in members] == [("launcher", b"socket code"), ("pkg.mod", b"more")]


def test_a_signature_after_the_archive_does_not_hide_it_and_other_programs_have_none():
    data = app({"m": b"x"}) + b"\x30\x82" + bytes(500)      # an Authenticode blob appended
    assert frozen.find(data) > 0 and frozen.entries(data, frozen.find(data))
    assert frozen.find(DLL) == -1
    # The magic alone, with lengths that point outside the file, is not an archive.
    assert frozen.find(b"MZ" + frozen.MAGIC + bytes(80)) == -1


def test_the_table_reader_takes_what_a_table_holds_and_refuses_code():
    toc = [("a", (0, 17, 3)), ("b.c", (1, 20, 4))]
    for value in (toc, dict(toc), ("x", 2**40, None, True)):
        assert frozen.read_marshal(marshal.dumps(value), 0) == value
    with pytest.raises(frozen.FrozenError, match="not one a table holds"):
        frozen.read_marshal(marshal.dumps(compile("x = 1", "f", "exec")), 0)
    with pytest.raises(frozen.FrozenError, match="cut short"):
        frozen.read_marshal(marshal.dumps(toc)[:-3], 0)


def test_an_entry_that_unpacks_past_its_stated_size_is_not_read():
    data, err = frozen.inflate(__import__("zlib").compress(bytes(1000)), 100)
    assert data is None and "more than its stated size" in err


def test_a_pyinstaller_app_is_laid_out_beside_itself_and_hashed(tmp_path):
    exe = app({"launcher": b"socket code", "encodings.utf_8": b"codec"})
    mod, findings, summary, inner = lay(tmp_path, {"Host/app.exe": exe, "Host/readme": b"no archive here"})
    assert files_under(mod) == ["Host/app.exe", "Host/app.exe.pyinstaller/PYZ.pyz/encodings.utf_8.pyc",
                                "Host/app.exe.pyinstaller/PYZ.pyz/launcher.pyc", "Host/app.exe.pyinstaller/main.pyc",
                                "Host/app.exe.pyinstaller/python311.dll", "Host/readme"]
    assert findings == [] and summary["Host/app.exe"]["pyinstaller"] is True
    # The PYZ stands in the hashes as itself, not as its modules.
    assert inner["Host/app.exe.pyinstaller/python311.dll"] == (64, hashlib.sha1(DLL).hexdigest())
    assert "Host/app.exe.pyinstaller/PYZ.pyz" in inner
    assert not any(p.startswith("Host/app.exe.pyinstaller/PYZ.pyz/") for p in inner)


def test_a_pyinstaller_app_inside_a_zip_is_laid_out_too(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Host.exe", app({"launcher": b"x"}))
        z.writestr("_internal/python311.dll", DLL)
        z.writestr("_internal/base_library.zip", b"PK not really")
    mod, findings, _, inner = lay(tmp_path, {"Hosting/Host.zip": buf.getvalue()}, zips=["Hosting/Host.zip"])
    assert "Hosting/Host.zip/Host.exe.pyinstaller/PYZ.pyz/launcher.pyc" in files_under(mod)
    assert set(inner) >= {"Hosting/Host.zip/Host.exe", "Hosting/Host.zip/_internal/python311.dll",
                          "Hosting/Host.zip/Host.exe.pyinstaller/python311.dll"}
    # A nested zip stands as itself; its entries do not reach the bundle check.
    assert "Hosting/Host.zip/_internal/base_library.zip" in inner
    assert [f["What"] for f in findings] == ["not a readable zip"]


def test_an_encrypted_pyz_is_an_alert_and_a_damaged_entry_is_for_review(tmp_path):
    pyz = bytearray(frozen.pack_pyz({"secret": b"payload"}))
    pyz[14:18] = b"\xde\xad\xbe\xef"                 # the member's zlib stream no longer reads
    key = [("pyimod00_crypto_key", "m", b"key")]     # what PyInstaller before 6.0 ships with --key
    _, findings, _, _ = lay(tmp_path, {"a.exe": build_with_raw_pyz(key, bytes(pyz)),
                                       "b.exe": build_with_raw_pyz([], bytes(pyz))})
    got = sorted((f["Tier"], f["What"], f["File"]) for f in findings)
    assert got == [("alert", "PyInstaller modules encrypted, not readable", "a.exe.pyinstaller/PYZ.pyz"),
                   ("review", "entry damaged, not read", "b.exe.pyinstaller/PYZ.pyz/secret.pyc")]


def build_with_raw_pyz(entries, pyz):
    """pack(), with a PYZ given as bytes rather than built from a dict."""
    real = frozen.pack_pyz
    frozen.pack_pyz = lambda members, magic: pyz
    try:
        return frozen.pack(entries + [("PYZ.pyz", "z", {})])
    finally:
        frozen.pack_pyz = real


def test_an_app_writes_against_the_versions_budget(tmp_path):
    big = bytes(5000)
    exe = frozen.pack([("python311.dll", "b", DLL), ("data/big.bin", "x", big)])
    mod, findings, summary, inner = lay(tmp_path, {"a.exe": exe}, budget=1000)
    assert (mod / "a.exe.pyinstaller/data/big.bin").stat().st_size == archives.HEAD
    assert "a.exe.pyinstaller/data/big.bin" not in inner
    assert ("review", "entry past the version's limit, read in part") in {(f["Tier"], f["What"]) for f in findings}


def test_the_python_that_compiled_a_pyz_is_read_from_its_header():
    import importlib.util
    data = frozen.pack([("main", "s", b"x"), ("PYZ-00.pyz", "z", {"a": b"x"})], magic=importlib.util.MAGIC_NUMBER)
    assert frozen.pyz_magics(data, frozen.find(data)) == {"PYZ-00.pyz": int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little")}
    assert frozen.pyz_magics(app(), frozen.find(app())) == {}

import io
import time
import zipfile

from rim_sentinel import archives
from rim_sentinel.fetch import ManifestFile


def make_zip(entries, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def headers(data):
    """Offsets of the local headers and of the central directory records, in order."""
    def find(sig):
        return [i for i in range(len(data)) if data[i:i + 4] == sig]
    return find(b"PK\x03\x04"), find(b"PK\x01\x02")


def files_under(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def lay(tmp_path, zips, budget=10**6):
    """Write each (path, bytes) zip under tmp_path/mod and lay them out. Returns (mod, findings, summary)."""
    mod = tmp_path / "mod"
    for path, data in zips:
        (mod / path).parent.mkdir(parents=True, exist_ok=True)
        (mod / path).write_bytes(data)
    findings, summary = archives.lay_out(mod, [p for p, _ in zips], budget, tmp_path / "held")
    return mod, findings, summary


def what(findings):
    return sorted((f["Tier"], f["What"], f["File"]) for f in findings)


def test_wanted_entries_are_written_and_art_text_and_baked_pieces_are_not(tmp_path):
    mod, findings, summary = lay(tmp_path, [("a.zip", make_zip([
        ("_engine/python311.dll", b"MZ" + bytes(62)), ("tools/run.ps1", b"echo"), ("lib/helper", b"\x7fELF"),
        ("Textures/a.png", b"png"), ("readme.txt", b"hi"), ("Textures/b.png.dds.split", b"x"),
        ("bake.manifest", b"m"), ("textures.info", b"i"), ("obj/Debug/x.dll", b"MZ"), ("dir/", b""),
    ]))])
    assert files_under(mod) == ["a.zip/_engine/python311.dll", "a.zip/lib/helper", "a.zip/tools/run.ps1"]
    assert summary["a.zip"] == {"entries": 9, "written": 3, "bytes": 72, "capped": []}
    assert findings == [] and files_under(tmp_path / "held") == []


def test_an_entry_that_climbs_out_is_written_inside_and_reported(tmp_path):
    _, findings, _ = lay(tmp_path, [("deep/a.zip", make_zip([
        ("../../evil.dll", b"MZ"), ("/abs/x.exe", b"MZ"), ("C:/win/y.dll", b"MZ"), ("a/./../b.dll", b"MZ")]))])
    inside = ["deep/a.zip/a/b.dll", "deep/a.zip/abs/x.exe", "deep/a.zip/evil.dll", "deep/a.zip/win/y.dll"]
    assert files_under(tmp_path) == [f"mod/{p}" for p in inside]
    assert what(findings) == [("review", "entry path leaves the archive", p) for p in inside]


def test_encrypted_and_unreadable_entries_are_alerts_and_not_read(tmp_path):
    data = bytearray(make_zip([("locked.dll", b"MZ"), ("odd.dll", b"MZ")], method=zipfile.ZIP_STORED))
    # zipfile writes neither, so the headers are edited: locked.dll gets the encrypted flag (local
    # header offset 6, central record offset 8), odd.dll compression method 99, AES, which zipfile
    # cannot read (offsets 8 and 10).
    local, central = headers(data)
    data[local[0] + 6] |= 1
    data[central[0] + 8] |= 1
    data[local[1] + 8:local[1] + 10] = (99).to_bytes(2, "little")
    data[central[1] + 10:central[1] + 12] = (99).to_bytes(2, "little")
    mod, findings, _ = lay(tmp_path, [("a.zip", bytes(data))])
    assert files_under(mod) == []
    assert what(findings) == [("alert", "entry encrypted, not readable", "a.zip/locked.dll"),
                              ("alert", "entry not readable here", "a.zip/odd.dll")]
    assert [f["Context"] for f in findings if f["File"] == "a.zip/odd.dll"] == ["compression method 99"]


def test_a_damaged_entry_keeps_what_it_read(tmp_path):
    # Larger than zipfile's 4 KB read-ahead, so the damage near its end is met after the head.
    data = bytearray(make_zip([("bad.dll", b"MZ" + bytes(20000))], method=zipfile.ZIP_STORED))
    local, _ = headers(data)
    data[local[0] + 30 + len("bad.dll") + 19000] ^= 0xFF  # a byte of the stored data: the CRC no longer matches
    mod, findings, _ = lay(tmp_path, [("a.zip", bytes(data))])
    kept = (mod / "a.zip/bad.dll").read_bytes()
    assert files_under(mod) == ["a.zip/bad.dll"] and kept[:2] == b"MZ" and len(kept) >= archives.HEAD
    assert what(findings) == [("review", "entry damaged, read in part", "a.zip/bad.dll")]


def test_a_file_that_is_not_a_zip_is_reported(tmp_path):
    mod, findings, _ = lay(tmp_path, [("a.zip", b"MZ not a zip at all")])
    assert what(findings) == [("review", "not a readable zip", "a.zip")]
    assert files_under(mod) == []


def test_zips_inside_zips_are_opened_to_a_depth(tmp_path):
    fourth = make_zip([("deepest.dll", b"MZ")])
    third = make_zip([("fourth.zip", fourth), ("third.dll", b"MZ")])
    second = make_zip([("third.zip", third), ("second.exe", b"MZ")])
    mod, findings, summary = lay(tmp_path, [("a.zip", make_zip([("nested/second.zip", second), ("first.dll", b"MZ")]))])
    assert files_under(mod) == [
        "a.zip/first.dll", "a.zip/nested/second.zip/second.exe", "a.zip/nested/second.zip/third.zip/third.dll"]
    assert what(findings) == [
        ("alert", "zip nested more than 3 deep, not opened", "a.zip/nested/second.zip/third.zip/fourth.zip")]
    assert summary["a.zip"]["entries"] == 6 and summary["a.zip"]["bytes"] == 6
    assert files_under(tmp_path / "held") == []


def test_past_the_budget_an_entry_keeps_its_head_and_the_largest_go_first(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "HEAD", 8)
    mod, findings, summary = lay(tmp_path, [("a.zip", make_zip([
        ("big.dll", b"MZ" * 50), ("small.dll", b"MZ" * 5), ("tool.ps1", b"x" * 20), ("mid.dll", b"MZ" * 20)]))],
        budget=60)
    sizes = {p: (mod / p).stat().st_size for p in files_under(mod)}
    assert sizes == {"a.zip/big.dll": 8, "a.zip/mid.dll": 40, "a.zip/small.dll": 10, "a.zip/tool.ps1": 8}
    assert (mod / "a.zip/big.dll").read_bytes() == b"MZMZMZMZ"
    assert summary["a.zip"]["capped"] == ["a.zip/big.dll", "a.zip/tool.ps1"] and summary["a.zip"]["bytes"] == 50
    assert what(findings) == [("review", "entry past the version's limit, read in part", "a.zip/big.dll"),
                              ("review", "entry past the version's limit, read in part", "a.zip/tool.ps1")]


def test_past_twenty_the_entries_over_the_budget_are_counted_not_named(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "HEAD", 2)
    mod, findings, _ = lay(tmp_path, [("a.zip", make_zip([(f"f{i:02}.dll", b"MZ" * 10) for i in range(25)]))], budget=0)
    assert len(files_under(mod)) == 25
    named = [f for f in findings if f["What"] == "entry past the version's limit, read in part"]
    assert len(named) == 20
    assert what([f for f in findings if f not in named]) == [("review", "5 more entries past the version's limit",
                                                               "a.zip/f20.dll")]


def test_a_header_that_overstates_the_size_does_not_hide_a_small_entry(tmp_path):
    payload = b"MZ" + bytes(100)
    data = bytearray(make_zip([("_engine/python311.dll", payload)], method=zipfile.ZIP_STORED))
    local, central = headers(data)
    data[local[0] + 22:local[0] + 26] = (0xFFFFFFF0).to_bytes(4, "little")
    data[central[0] + 24:central[0] + 28] = (0xFFFFFFF0).to_bytes(4, "little")
    mod, findings, summary = lay(tmp_path, [("a.zip", bytes(data))])
    assert (mod / "a.zip/_engine/python311.dll").read_bytes() == payload
    assert findings == [] and summary["a.zip"]["bytes"] == len(payload)


def test_a_repeated_name_keeps_its_name_in_a_spill_folder_the_mod_cannot_block(tmp_path):
    (tmp_path / "mod").mkdir()
    (tmp_path / "mod" / "Host.zip.~0").write_bytes(b"the mod's own file")
    mod, findings, _ = lay(tmp_path, [("Host.zip", make_zip([
        ("_engine/python311.dll", b"not a binary"), ("_engine/python311.dll", b"MZ" + bytes(200))]))])
    assert files_under(mod) == ["Host.zip.~0", "Host.zip.~1/0/_engine/python311.dll", "Host.zip/_engine/python311.dll"]
    assert (mod / "Host.zip.~1/0/_engine/python311.dll").read_bytes()[:2] == b"MZ"
    assert (mod / "Host.zip.~0").read_bytes() == b"the mod's own file" and findings == []


def test_many_repeated_names_take_linear_time(tmp_path):
    start = time.monotonic()
    _, findings, summary = lay(tmp_path, [("a.zip", make_zip([("a.dll", b"MZ")] * 3000))])
    assert summary["a.zip"]["written"] == 3000 and findings == []
    assert time.monotonic() - start < 10


def test_more_entries_than_max_files_is_an_alert(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "MAX_FILES", 3)
    mod, findings, _ = lay(tmp_path, [("a.zip", make_zip([(f"{c}.dll", b"MZ") for c in "abcde"]))])
    assert len(files_under(mod)) == 3
    assert what(findings) == [("alert", "more than 3 entries to write, the rest not read", "a.zip")]
    assert findings[0]["Context"] == "2 not read"


def test_the_zip_is_read_outside_the_mod_so_no_file_of_the_mods_is_touched(tmp_path):
    (tmp_path / "mod" / "Hosting" / "Host.zip.~zip").mkdir(parents=True)
    (tmp_path / "mod" / "Hosting" / "Host.zip.~zip" / "x.dll").write_bytes(b"MZ own")
    (tmp_path / "mod" / "Hosting" / "Host.zip.zip").write_bytes(b"MZ own too")
    mod, _, _ = lay(tmp_path, [("Hosting/Host.zip", make_zip([("y.dll", b"MZ")]))])
    assert files_under(mod) == ["Hosting/Host.zip.zip", "Hosting/Host.zip.~zip/x.dll", "Hosting/Host.zip/y.dll"]
    assert (mod / "Hosting/Host.zip.zip").read_bytes() == b"MZ own too"


def test_lay_out_puts_a_folder_in_each_zips_place_within_one_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "HEAD", 4)
    mod, findings, summary = lay(tmp_path, [
        ("Hosting/Host.zip", make_zip([("_engine/python311.dll", b"MZ" * 10)])),
        ("Assets.zip", make_zip([("Textures/a.png.dds.split", b"x"), ("bake.manifest", b"m")])),
        ("Late.zip", make_zip([("late.dll", b"MZ" * 10)]))], budget=30)
    mod.joinpath("Gone.zip").unlink(missing_ok=True)
    assert files_under(mod) == ["Hosting/Host.zip/_engine/python311.dll", "Late.zip/late.dll"]
    assert (mod / "Late.zip/late.dll").stat().st_size == 4
    assert summary["Assets.zip"] == {"entries": 2, "written": 0, "bytes": 0, "capped": []}
    assert summary["Hosting/Host.zip"]["bytes"] == 20 and summary["Late.zip"]["capped"] == ["Late.zip/late.dll"]
    assert what(findings) == [("review", "entry past the version's limit, read in part", "Late.zip/late.dll")]
    _, summary = archives.lay_out(mod, ["Gone.zip"], 10, tmp_path / "held")
    assert summary == {"Gone.zip": {"left out": "not downloaded"}}


def test_zips_select_left_out_are_findings():
    capped = [ManifestFile("Big.zip", 10**9, "a"), ManifestFile("huge.dll", 10**9, "b")]
    assert what(archives.left_out(capped)) == [("review", "zip past the size limit, not opened", "Big.zip")]

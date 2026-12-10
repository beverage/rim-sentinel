import pytest

from rim_sentinel.fetch import FetchError, ManifestFile, parse_manifest, select

LISTING = """Content Manifest for Depot 294100

Manifest ID / date     : 5102372709908022210 / 12/09/2026 16:05:07
Total number of files  : 6

          Size Chunks File SHA                                 Flags Name
             0      0 0000000000000000000000000000000000000000    40 About
           572      1 D0473EFD9BFEFA57B275DA7A91EB5D119E73E7C9     0 About/About.xml
        923546      1 b1825fcb4d303803bd8862f6e2e544fe23ffb2f7     0 About/preview.png
         40960      1 1111111111111111111111111111111111111111     0 1.6/Assemblies/Foo.dll
          2048      1 2222222222222222222222222222222222222222     0 Tools\\my setup.ps1
       9000000      1 3333333333333333333333333333333333333333     0 AssetBundles/bundle
"""


def test_parse_drops_directories_and_keeps_spaces():
    files = parse_manifest(LISTING)
    assert [x.path for x in files] == ["About/About.xml", "About/preview.png", "1.6/Assemblies/Foo.dll",
                                       "Tools/my setup.ps1", "AssetBundles/bundle"]
    assert files[0].sha1 == "d0473efd9bfefa57b275da7a91eb5d119e73e7c9" and files[0].size == 572


def test_parse_refuses_a_listing_without_a_table():
    with pytest.raises(FetchError):
        parse_manifest("Error: access denied\n")


def test_select_skips_inert_files_and_caps_by_size_dlls_first():
    sel = select(parse_manifest(LISTING), cap_bytes=50_000)
    assert [x.path for x in sel.code] == ["1.6/Assemblies/Foo.dll", "Tools/my setup.ps1"]
    assert [x.path for x in sel.inert] == ["About/About.xml", "About/preview.png"]
    assert [x.path for x in sel.capped] == ["AssetBundles/bundle"]


def test_extensionless_and_unknown_files_count_as_code():
    sel = select([ManifestFile("lib/helper", 10, "a"), ManifestFile("x.weird", 10, "b"),
                  ManifestFile(".hidden", 10, "c")], cap_bytes=10**9)
    assert {x.path for x in sel.code} == {"lib/helper", "x.weird", ".hidden"}


def test_zips_are_fetched_after_the_code_up_to_their_own_limit():
    files = [ManifestFile("Assemblies/A.dll", 100, "a"), ManifestFile("Assets.zip", 300, "b"),
             ManifestFile("Host.zip", 900, "c"), ManifestFile("tools/x.ps1", 50, "d"),
             ManifestFile("Pack.7z", 10, "e"), ManifestFile("obj/Old.zip", 10, "f"), ManifestFile("Tiny.zip", 10, "g")]
    sel = select(files, cap_bytes=500, archive_bytes=800)
    assert [x.path for x in sel.code] == ["Assemblies/A.dll", "tools/x.ps1"]
    assert [x.path for x in sel.archives] == ["Tiny.zip", "Assets.zip"]
    assert [x.path for x in sel.capped] == ["Host.zip"]                 # past archive_bytes
    assert {x.path for x in sel.inert} == {"Pack.7z", "obj/Old.zip"}
    # What the code leaves of the cap bounds the zips too.
    assert [x.path for x in select(files, cap_bytes=200, archive_bytes=800).archives] == ["Tiny.zip"]


def test_folders_the_scanner_skips_and_archives_are_not_fetched():
    sel = select([ManifestFile(".git/objects/ab/cdef", 10, "a"), ManifestFile("Source/obj/x.dll", 10, "b"),
                  ManifestFile("Textures.zip", 10, "c"), ManifestFile("Obj/y.dll", 10, "d"),
                  ManifestFile("Assets.zip.stamps", 10, "e")], cap_bytes=10**9)
    assert [x.path for x in sel.code] == ["Obj/y.dll"]

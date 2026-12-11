"""Reading a version's About.xml."""

from rim_sentinel import about
from rim_sentinel.fetch import ManifestFile

FULL = b"""\xef\xbb\xbf<?xml version="1.0" encoding="utf-8"?>
<ModMetaData>
  <modDependencies>
    <li><packageId>brrainz.harmony</packageId><displayName>Harmony</displayName></li>
  </modDependencies>
  <name>Some Mod</name>
  <PackageId>Someone.SomeMod</PackageId>
  <author>Someone</author>
  <supportedVersions><li>1.6</li><li>1.7</li></supportedVersions>
  <modDependenciesByVersion>
    <v1.7><li><packageId>Ludeon.RimWorld.Odyssey</packageId></li><li><packageId>brrainz.Harmony</packageId></li></v1.7>
  </modDependenciesByVersion>
  <loadAfter><li>Ludeon.RimWorld</li></loadAfter>
  <loadAfterByVersion><v1.7><li>Other.Mod</li></v1.7></loadAfterByVersion>
  <url>https://github.com/someone/somemod</url>
</ModMetaData>
"""


def test_reads_the_fields_and_keeps_other_mods_ids_out_of_its_own():
    a = about.parse(FULL)
    assert a["about_parse"] == "ok"
    assert a["package_id"] == "someone.somemod" and a["package_id_raw"] == "Someone.SomeMod"
    assert a["name"] == "Some Mod" and a["author"] == "Someone"
    assert a["supported_versions"] == ["1.6", "1.7"]
    assert a["dependencies"] == ["brrainz.harmony", "ludeon.rimworld.odyssey"]
    assert a["load_after"] == ["ludeon.rimworld", "other.mod"]
    assert a["url"] == "https://github.com/someone/somemod"


def test_authors_list_is_joined():
    a = about.parse(b"<ModMetaData><packageId>a.b</packageId><authors><li>X</li><li>Y</li></authors></ModMetaData>")
    assert a["author"] == "X, Y"


def test_a_file_xml_refuses_falls_back_to_patterns():
    text = b"""<ModMetaData>
  <modDependencies><li><packageId>brrainz.harmony</packageId></li></modDependencies>
  <name>Salt & Pepper</name>
  <packageId>Cook.SaltPepper</packageId>
  <description>Tea & biscuits</description>
  <supportedVersions><li>1.6</li></supportedVersions>
</ModMetaData>"""
    a = about.parse(text)
    assert a["about_parse"] == "fallback"
    assert a["package_id"] == "cook.saltpepper" and a["name"] == "Salt & Pepper"
    assert a["dependencies"] == ["brrainz.harmony"] and a["supported_versions"] == ["1.6"]


def test_missing_and_oversized():
    assert about.parse(None)["about_parse"] == "missing"
    assert about.parse(b" " * (about.MAX_BYTES + 1))["about_parse"] == "too large"


def test_find_takes_the_root_about_without_case():
    files = [ManifestFile("1.6/About/About.xml", 1, "a"), ManifestFile("about/ABOUT.xml", 2, "b")]
    assert about.find(files).sha1 == "b"
    assert about.find(files[:1]) is None


def test_links_come_from_the_description_and_url_even_when_xml_refuses_the_file():
    good = (b"<ModMetaData><packageId>A.B</packageId><url>https://github.com/owner/mod/issues</url>"
            b"<description>Wiki: https://owner.github.io/Mod/wiki.html</description></ModMetaData>")
    assert about.parse(good)["links"] == {"source": ["https://github.com/owner/mod"],
                                          "channel": ["https://owner.github.io/Mod/"]}
    bad = good.replace(b"Wiki:", b"Wiki & more:")
    parsed = about.parse(bad)
    assert parsed["about_parse"] == "fallback" and parsed["links"] == about.parse(good)["links"]
    assert about.parse(None)["links"] == {"source": [], "channel": []}

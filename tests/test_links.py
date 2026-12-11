from rim_sentinel import links


def test_source_links_are_cut_to_the_repository_root():
    text = ("[url=https://github.com/example-owner/example-mod/tree/main/Source]source[/url] "
            "https://github.com/example-owner/example-mod/releases/latest and "
            "https://www.github.com/Example-Owner/Example-Mod.git")
    assert links.extract(text)["source"] == ["https://github.com/example-owner/example-mod"]


def test_gitlab_groups_nest_and_routes_end_the_root():
    text = ("https://gitlab.com/group/sub/project/-/blob/main/About/About.xml "
            "https://gitgud.io/someone/mod/tree/master")
    assert links.extract(text)["source"] == ["https://gitlab.com/group/sub/project", "https://gitgud.io/someone/mod"]


def test_owner_pages_count_and_site_pages_do_not():
    text = ("https://github.com/example-owner https://github.com/sponsors/example-owner "
            "https://github.com/user-attachments/assets/abc https://github.com/orgs/example-org/repositories "
            "https://codeberg.org/someone/thing https://bitbucket.org/someone/thing/src/main/")
    assert links.extract(text)["source"] == [
        "https://github.com/example-owner", "https://codeberg.org/someone/thing", "https://bitbucket.org/someone/thing"]


def test_image_hosts_and_images_are_not_links():
    text = ("[img]https://raw.githubusercontent.com/example-owner/example-mod/main/banner.png[/img] "
            "https://raw.githubusercontent.com/example-owner/example-mod/main/notes.md "
            "[img]https://example-owner.github.io/Example/media/title.png[/img] "
            "[IMG]https://github.com/example-owner/example-mod/blob/main/x.png?raw=true[/IMG]")
    assert links.extract(text) == {"source": [], "channel": []}


def test_addresses_without_a_scheme_on_known_hosts():
    text = "Source: github.com/example-owner/example-mod. Chat: discord.gg/AbCd123!"
    assert links.extract(text) == {"source": ["https://github.com/example-owner/example-mod"],
                                   "channel": ["https://discord.gg/AbCd123"]}


def test_a_lookalike_host_is_not_matched_without_a_scheme():
    assert links.extract("notgithub.com/a/b mygithub.com/a/b")["source"] == []


def test_discord_invites_in_one_spelling_and_message_links_left_out():
    text = ("https://discord.gg/AbCd123 https://discord.com/invite/AbCd123 https://discord.gg/invite/AbCd123 "
            "https://discordapp.com/invite/XyZ987 https://discord.com/channels/1/2/3 https://discord.gg/invite")
    assert links.extract(text)["channel"] == ["https://discord.gg/AbCd123", "https://discord.gg/XyZ987"]


def test_discord_invite_codes_keep_their_case():
    assert links.extract("https://discord.gg/abc https://discord.gg/ABC")["channel"] == [
        "https://discord.gg/abc", "https://discord.gg/ABC"]


def test_qq_groups_are_channels():
    text = "[url=https://qm.qq.com/q/Ab12Cd]QQ group[/url]"
    assert links.extract(text)["channel"] == ["https://qm.qq.com/q/Ab12Cd"]


def test_pages_sites_are_channels_cut_to_the_site_root():
    text = ("https://example-owner.github.io/ExampleMod/manual.html "
            "https://example-owner.github.io/ExampleMod/guide.html#part "
            "https://someone.github.io https://someone.github.io/about.html "
            "https://group.gitlab.io/wiki/")
    assert links.extract(text)["channel"] == [
        "https://example-owner.github.io/ExampleMod/", "https://someone.github.io/", "https://group.gitlab.io/wiki/"]


def test_steam_link_filter_is_unwrapped_in_both_spellings():
    for param in ("u", "url"):
        text = f"https://steamcommunity.com/linkfilter/?{param}=https%3A%2F%2Fgithub.com%2Fexample-owner%2Fexample-mod"
        assert links.extract(text)["source"] == ["https://github.com/example-owner/example-mod"]


def test_trailing_punctuation_and_bbcode_end_an_address():
    text = "(see https://github.com/example-owner/example-mod), [url=https://discord.gg/AbCd]join[/url]."
    assert links.extract(text) == {"source": ["https://github.com/example-owner/example-mod"],
                                   "channel": ["https://discord.gg/AbCd"]}


def test_other_sites_are_neither():
    text = ("https://steamcommunity.com/sharedfiles/filedetails/?id=1 https://ko-fi.com/someone "
            "https://www.patreon.com/someone https://gist.github.com/someone/abc https://example.com/github.com/a/b")
    assert links.extract(text) == {"source": [], "channel": []}


def test_several_texts_merge_in_order():
    found = links.extract("https://github.com/a/b", None, "", "https://github.com/A/B https://discord.gg/x")
    assert found == {"source": ["https://github.com/a/b"], "channel": ["https://discord.gg/x"]}
    assert links.merge(found, None, {"source": ["https://gitlab.com/c/d"]}) == {
        "source": ["https://github.com/a/b", "https://gitlab.com/c/d"], "channel": ["https://discord.gg/x"]}


def test_case_folds_only_where_the_site_ignores_it():
    text = ("https://github.com/Owner/Repo https://github.com/owner/repo "
            "https://qm.qq.com/q/Ab12 https://qm.qq.com/q/ab12 "
            "https://owner.github.io/Wiki/ https://owner.github.io/wiki/")
    found = links.extract(text)
    assert found["source"] == ["https://github.com/Owner/Repo"]
    assert found["channel"] == ["https://qm.qq.com/q/Ab12", "https://qm.qq.com/q/ab12",
                                "https://owner.github.io/Wiki/", "https://owner.github.io/wiki/"]


def test_an_unclosed_image_tag_keeps_the_text_after_it():
    assert links.extract("[img]https://github.com/a/b")["source"] == ["https://github.com/a/b"]
    assert links.extract("[img]x[/img] https://github.com/a/b [IMG]y")["source"] == ["https://github.com/a/b"]


def test_crafted_text_takes_linear_time():
    import time
    from rim_sentinel import about, disclosure
    tags = ("<description>", "<packageId>", "<name>", "<supportedVersions>", "<modDependencies>", "<loadAfter>")
    texts = ["[img]" * 200_000, "[img]https://github.com/a/b " * 40_000] + [tag * 80_000 for tag in tags]
    texts.append("<supportedVersions>" + "<li>" * 80_000 + "</supportedVersions>")
    texts.append("<modDependencies>" + "<packageId>" * 80_000 + "</modDependencies>")
    for text in texts:
        start = time.time()
        links.extract(text)
        about.parse(("<ModMetaData><packageId>a&b</packageId>" + text).encode())
        about.parse(("<ModMetaData>&" + text).encode())
        disclosure.about_description(("<ModMetaData>&" + text).encode())
        assert time.time() - start < 2, text[:20]


def test_the_fallback_reads_what_the_patterns_did():
    from rim_sentinel import about
    text = (b"<ModMetaData><name> A & B </name><packageId>Own.Mod</packageId><author>Me</author>"
            b"<supportedVersions><li>1.6</li><li> 1.7 </li><li></li></supportedVersions>"
            b"<modDependencies><li><packageId> Dep.One </packageId></li><li><packageId>dep.two</packageId></li>"
            b"</modDependencies><loadAfter><li>after.mod</li></loadAfter>"
            b"<modDependenciesByVersion><v1.6><li><packageId>other.mod</packageId></li></v1.6></modDependenciesByVersion>"
            b"<url>https://github.com/o/r</url><description>see https://discord.gg/x</description></ModMetaData>")
    a = about.parse(text)
    assert a["about_parse"] == "fallback" and a["package_id"] == "own.mod" and a["name"] == "A & B"
    assert a["author"] == "Me" and a["supported_versions"] == ["1.6", "1.7"]
    assert a["dependencies"] == ["dep.one", "dep.two"] and a["url"] == "https://github.com/o/r"
    assert a["links"] == {"source": ["https://github.com/o/r"], "channel": ["https://discord.gg/x"]}
    # A packageId inside a list is another mod's, not this one's.
    inside = b"<ModMetaData>&<modDependencies><packageId>dep.one</packageId></modDependencies><packageId>Own</packageId></ModMetaData>"
    assert about.parse(inside)["package_id"] == "own"
    unclosed = b"<ModMetaData>&<loadAfter><packageId>dep.one</packageId><packageId>Own</packageId></ModMetaData>"
    assert about.parse(unclosed)["package_id"] == "dep.one"

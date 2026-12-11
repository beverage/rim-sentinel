"""What a mod's own text says about collecting or sending data."""

from rim_sentinel import disclosure, steam


def terms(text):
    return [m["term"] for m in disclosure.mentions(text)]


def test_plain_mentions_are_found_once_each_with_their_words():
    text = ("[b]Online stats[/b]\nThis mod collects anonymous usage statistics and your SteamID. "
            "You can opt out in the settings. Telemetry is sent to our server.")
    found = disclosure.mentions(text)
    assert [m["term"] for m in found] == ["telemetry", "usage data", "data collection", "opt in or out", "Steam ID"]
    assert all(len(m["text"]) <= disclosure.SNIPPET for m in found)
    assert "SteamID" in next(m["text"] for m in found if m["term"] == "Steam ID")


def test_log_uploaders_say_so_in_their_own_words():
    assert terms("Adds a button that uploads your log to a paste site.") == ["uploads"]
    assert terms("Log publishing: share your logs with one click.") == ["uploads"]
    assert terms("Sends the error report to the developer.") == ["sends data"]


def test_ordinary_mod_text_mentions_nothing():
    assert terms("Adds a bar counter, stools and wine racks. Compatible with Vanilla Expanded. "
                 "Report bugs in the comments. Save-game safe to add.") == []


def test_a_link_is_not_read_as_words():
    assert terms("Source: https://github.com/someone/telemetry-free [url=https://x.y/analytics]wiki[/url]") == []


def test_about_description_is_read_from_xml_and_from_a_file_xml_refuses():
    good = b"<ModMetaData><name>N</name><description>We collect no data.\nUploads your log on request.</description></ModMetaData>"
    assert "Uploads your log" in disclosure.about_description(good)
    bad = b"<ModMetaData><description>Fish & chips telemetry</description><bad></ModMetaData>"
    assert disclosure.about_description(bad) == "Fish & chips telemetry"
    assert disclosure.about_description(b"<ModMetaData><name>N</name></ModMetaData>") == ""
    assert disclosure.about_description(None) is None


def test_the_sentence_says_which_source_said_what():
    silent = disclosure.check("Adds furniture.", "Adds furniture.")
    assert disclosure.sentence(silent) == ("Neither its Steam description nor its About.xml description "
                                           "mentions collecting or sending data.")
    told = disclosure.check("Sends telemetry.", "")
    assert disclosure.sentence(told) == "Its Steam description mentions telemetry; its About.xml description does not."
    unread = disclosure.check(None, "")
    assert disclosure.sentence(unread) == ("Its About.xml description does not mention collecting or sending data; "
                                           "the Steam description could not be read.")


def test_wanted_only_for_identity_and_log_sends():
    assert disclosure.wanted(["network|X", "identity-send|Steam ID"])
    assert disclosure.wanted(["log-send|game log"])
    assert not disclosure.wanted(["network|X", "file-upload|Y"])


def test_steam_description_reads_the_full_text_and_none_for_a_missing_item():
    def get(url):
        assert "publishedfileids%5B0%5D=42" in url
        return {"response": {"publishedfiledetails": [{"result": 1, "file_description": "Hello"}]}}
    assert steam.description("k", 42, get=get) == "Hello"
    assert steam.description("k", 42, get=lambda u: {"response": {"publishedfiledetails": [{"result": 9}]}}) is None


def test_a_denial_is_reported_as_one_and_a_plain_mention_wins():
    found = disclosure.mentions("No telemetry, ever. We collect no data and don't upload your logs.")
    assert [(m["term"], m["denied"]) for m in found] == [
        ("telemetry", True), ("data collection", True), ("uploads", True)]
    assert disclosure.sentence(disclosure.check("No telemetry, ever.", "")) == (
        "Its Steam description denies telemetry; its About.xml description does not.")
    both = disclosure.mentions("No telemetry by default. Turn on telemetry in the settings to help.")
    assert [(m["term"], m["denied"]) for m in both] == [("telemetry", False)]


def test_game_lore_about_data_does_not_count():
    assert terms("The relay sends data to the comms console. Colonists collect data from ancient cores.") == []
    assert terms("It sends your stats to our server.") == ["sends data"]


def test_opting_in_is_found_in_its_other_forms():
    assert terms("Players can opt into crash stats.") == ["opt in or out"]
    assert terms("Opting out is in the mod settings.") == ["opt in or out"]
    assert terms("Opting for the blue paint is fine. Options are in the settings.") == []


def test_the_fallback_reads_a_description_tag_with_attributes():
    bad = b'<ModMetaData><description xml:space="preserve">We send telemetry & more</description ><x></ModMetaData>'
    assert disclosure.about_description(bad) == "We send telemetry & more"


def test_the_disclosure_is_sent_to_supabase_and_survives_a_rebuilt_summary():
    from rim_sentinel import events
    told = disclosure.check("Adds chairs.", "")
    assert "disclosure" in events.SENT_DETAIL
    sent = {f: v for f, v in {"disclosure": told, "samples": {}}.items() if f in events.SENT_DETAIL}
    assert events.summary("gain", ["identity-send|Steam ID"], "h1", sent).endswith(
        "Neither its Steam description nor its About.xml description mentions collecting or sending data.")


def test_a_negation_in_an_earlier_clause_does_not_deny():
    found = disclosure.mentions("Doesn't need HugsLib, uploads your log on request.")
    assert [(m["term"], m["denied"]) for m in found] == [("uploads", False)]


def test_a_description_in_another_script_is_not_checked():
    zh = "本模组会在你点击按钮时上传你的日志文件到服务器。"
    told = disclosure.check(zh, "Adds chairs.")
    assert told["steam"] == disclosure.FOREIGN
    assert disclosure.sentence(told) == ("Its About.xml description does not mention collecting or sending data; "
                                         "the Steam description is not in English, so not checked.")

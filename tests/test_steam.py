import urllib.parse

from rim_sentinel import steam


def raw(i, updated, created=0, hcontent=None, file_type=0):
    return {"publishedfileid": str(i), "hcontent_file": hcontent or f"h{i}-{updated}", "title": f"Mod {i}",
            "creator": "7656", "time_updated": updated, "time_created": created, "file_size": 1000,
            "subscriptions": i, "file_type": file_type, "banned": False, "consumer_appid": 294100, "result": 1}


class FakeSteam:
    """Pages of QueryFiles results per listing, served by cursor; records every cursor asked for.

    pages is the by-last-update listing, published the by-publication one (empty unless given)."""

    def __init__(self, pages, published=None):
        self.pages = {steam.BY_LAST_UPDATE: pages, steam.BY_PUBLICATION: published or [[]]}
        self.asked = {steam.BY_LAST_UPDATE: [], steam.BY_PUBLICATION: []}

    def __call__(self, url):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        qt, cur = int(q["query_type"][0]), q["cursor"][0]
        self.asked[qt].append(cur)
        pages = self.pages[qt]
        i = 0 if cur == "*" else int(cur)
        nxt = str(i + 1) if i + 1 < len(pages) else None
        return {"response": {"publishedfiledetails": pages[i], "next_cursor": nxt, "total": 999}}


def test_recent_reads_past_rough_order_and_stops_on_an_all_old_page():
    pages = [
        [raw(1, 1000), raw(2, 990), raw(3, 400)],   # 3 is old but sits early: keep going
        [raw(4, 600), raw(5, 300)],                 # 4 is within the margin
        [raw(6, 100), raw(7, 50)],                  # all older than the floor: stop here
        [raw(8, 999)],                              # never read
    ]
    fake = FakeSteam(pages)
    items, n = steam.recent("k", since=900, margin=400, get=fake)
    assert sorted(int(i["id"]) for i in items) == [1, 2, 4]
    assert n == 4 and fake.asked[steam.BY_LAST_UPDATE] == ["*", "1", "2"]


def test_recent_keeps_the_newest_record_of_an_item_listed_twice():
    fake = FakeSteam([[raw(1, 1000, hcontent="new"), raw(1, 950, hcontent="old")], [raw(2, 10)]])
    items, _ = steam.recent("k", since=900, margin=0, get=fake)
    assert [(i["id"], i["hcontent"]) for i in items] == [("1", "new")]


def test_recent_finds_new_items_the_last_update_listing_leaves_out():
    # Steam's by-last-update listing never shows an item that has not been updated since it was
    # published, so 5 and 6 reach the poll only through the by-publication listing.
    updated = [[raw(1, 1000, created=100), raw(2, 950, created=920)], [raw(3, 10)]]
    published = [
        [raw(5, 990, created=990), raw(2, 950, created=920), raw(6, 700, created=700)],
        [raw(7, 200, created=200), raw(8, 150, created=150)],   # all published before the floor
        [raw(9, 999, created=999)],                             # never read
    ]
    fake = FakeSteam(updated, published)
    items, n = steam.recent("k", since=900, margin=300, get=fake)
    assert sorted(int(i["id"]) for i in items) == [1, 2, 5, 6]
    assert fake.asked[steam.BY_PUBLICATION] == ["*", "1"] and n == 4


def test_scannable_drops_collections_and_empty_content():
    assert steam.scannable(steam.normalize(raw(1, 5)))
    assert not steam.scannable(steam.normalize(raw(1, 5, file_type=2)))
    assert not steam.scannable(steam.normalize(raw(1, 5, hcontent="0")))


def test_details_asks_by_id_in_chunks_and_drops_what_steam_does_not_return():
    asked = []

    def get(url):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        ids = [v[0] for k, v in sorted(q.items()) if k.startswith("publishedfileids")]
        asked.append(ids)
        return {"response": {"publishedfiledetails": [
            raw(int(i), 50) if i != "7" else {"publishedfileid": "7", "result": 9} for i in ids]}}

    got = steam.details("k", ["5", "6", "7", 5], get=get, chunk=2)
    assert asked == [["5", "6"], ["7"]]
    assert sorted(got) == ["5", "6"] and got["5"]["file_size"] == 1000 and got["6"]["hcontent"] == "h6-50"


def test_user_files_pages_through_the_account_and_keeps_scannable_items():
    asked = []

    def fake(url):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        page = int(q["page"][0])
        asked.append((q["steamid"][0], page))
        rows = {1: [raw(1, 10), raw(2, 20, file_type=2)], 2: [raw(3, 30)]}[page]
        return {"response": {"publishedfiledetails": rows, "total": 3}}

    items = steam.user_files("k", "7656", get=fake, per_page=2)
    assert sorted(i["id"] for i in items) == ["1", "3"]       # 2 is a collection
    assert asked == [("7656", 1), ("7656", 2)]                 # a short page ends the listing


def test_a_listing_record_carries_its_description_links_and_none_without_a_description():
    from rim_sentinel import steam
    with_desc = steam.normalize({"publishedfileid": "1", "file_description": "[url=https://github.com/o/r]src[/url]"})
    assert with_desc["links"] == {"source": ["https://github.com/o/r"], "channel": []}
    assert steam.normalize({"publishedfileid": "1"})["links"] is None

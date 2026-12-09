import urllib.parse

from rim_sentinel import steam


def raw(i, updated, created=0, hcontent=None, file_type=0):
    return {"publishedfileid": str(i), "hcontent_file": hcontent or f"h{i}-{updated}", "title": f"Mod {i}",
            "creator": "7656", "time_updated": updated, "time_created": created, "file_size": 1000,
            "subscriptions": i, "file_type": file_type, "banned": False, "consumer_appid": 294100, "result": 1}


class FakeSteam:
    """Pages of QueryFiles results, served by cursor; records every cursor asked for."""

    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def __call__(self, url):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        cur = q["cursor"][0]
        self.asked.append(cur)
        i = 0 if cur == "*" else int(cur)
        nxt = str(i + 1) if i + 1 < len(self.pages) else None
        return {"response": {"publishedfiledetails": self.pages[i], "next_cursor": nxt, "total": 999}}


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
    assert n == 3 and fake.asked == ["*", "1", "2"]


def test_recent_keeps_the_newest_record_of_an_item_listed_twice():
    fake = FakeSteam([[raw(1, 1000, hcontent="new"), raw(1, 950, hcontent="old")], [raw(2, 10)]])
    items, _ = steam.recent("k", since=900, margin=0, get=fake)
    assert [(i["id"], i["hcontent"]) for i in items] == [("1", "new")]


def test_scannable_drops_collections_and_empty_content():
    assert steam.scannable(steam.normalize(raw(1, 5)))
    assert not steam.scannable(steam.normalize(raw(1, 5, file_type=2)))
    assert not steam.scannable(steam.normalize(raw(1, 5, hcontent="0")))

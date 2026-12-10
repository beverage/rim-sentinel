from rim_sentinel import cli


def f(cls, what, tier="alert"):
    return {"Tier": tier, "Class": cls, "What": what}


def complete():
    out = [f(c, "x") for c in cli.CANARY_ALERTS]
    for e in cli.CANARY_ENGINES:
        out += [f("script-host", f"{e}: A.B::Run"), f("script-host", f"{e}: defines A.B"),
                f("script-host", f"{e}: references A.B")]
    return out + [f(c, w) for c, w in cli.CANARY_FINDINGS]


def test_a_complete_canary_has_no_gaps():
    assert cli.canary_gaps(complete()) == []


def test_each_host_route_is_checked_per_engine():
    # A host found only by call and in the stand-in library, never by type reference, is a gap,
    # though the script-host class is present.
    found = [x for x in complete() if x["What"] != "Lua: references A.B"]
    assert cli.canary_gaps(found) == ["script-host references Lua"]


def test_a_route_inside_a_tripped_class_is_checked():
    found = [x for x in complete() if (x["Class"], x["What"]) != ("shell-string", "iex")]
    assert cli.canary_gaps(found) == ["shell-string iex"]

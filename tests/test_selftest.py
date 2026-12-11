from rim_sentinel import cli


def f(cls, what, tier="alert", where=None):
    return {"Tier": tier, "Class": cls, "What": what, "Where": where}


def complete():
    out = [f(c, "x") for c in cli.CANARY_ALERTS]
    for e in cli.CANARY_ENGINES:
        out += [f("script-host", f"{e}: A.B::Run"), f("script-host", f"{e}: defines A.B"),
                f("script-host", f"{e}: references A.B")]
    inside = [dict(f(c, "x"), File=prefix + "file") for c, prefix in cli.CANARY_IN]
    return (out + [f(c, w) for c, w in cli.CANARY_FINDINGS] + [f(c, "x", where=w) for c, w in cli.CANARY_AT]
            + inside)


def test_a_complete_canary_has_no_gaps():
    assert cli.canary_gaps(complete()) == []


def test_each_host_route_is_checked_per_engine():
    # A host found only by call and in the stand-in library, never by type reference, is a gap,
    # though the script-host class is present.
    found = [x for x in complete() if x["What"] != "Lua: references A.B"]
    assert cli.canary_gaps(found) == ["script-host references Lua"]


def test_a_class_is_checked_where_it_must_and_must_not_be():
    found = [x for x in complete() if x["Where"] != "ModScanCanary.NeverCalled::StartLiteral"]
    assert cli.canary_gaps(found) == ["process at ModScanCanary.NeverCalled::StartLiteral"]
    found = complete() + [f("process", "System.Diagnostics.Process::Start", where="ModScanCanary.NeverCalled::Help")]
    assert cli.canary_gaps(found) == ["process wrongly at ModScanCanary.NeverCalled::Help"]


def test_an_interpreter_outside_the_zip_does_not_stand_in_for_the_zipped_one():
    found = [x for x in complete() if x.get("File") != "engine/packed.zip/file"] + [
        dict(f("bundled-interpreter", "Python interpreter"), File="engine/bin/python3")]
    assert cli.canary_gaps(found) == ["bundled-interpreter in engine/packed.zip/"]


def test_each_hidden_place_is_checked_on_its_own():
    # Mining found in the Python script does not stand in for mining in the PyInstaller app.
    found = [x for x in complete() if x.get("File") != "engine/app.exe.pyinstaller/PYZ.pyz/file"]
    assert cli.canary_gaps(found) == ["mining in engine/app.exe.pyinstaller/PYZ.pyz/"]


def test_a_class_is_checked_in_files_it_must_not_be_in():
    found = complete() + [dict(f("elevation", "admin prompt: sudo -E"), File="tools/helper.py")]
    assert cli.canary_gaps(found) == ["elevation wrongly in tools/helper.py"]


def test_a_route_inside_a_tripped_class_is_checked():
    found = [x for x in complete() if (x["Class"], x["What"]) != ("shell-string", "iex")]
    assert cli.canary_gaps(found) == ["shell-string iex"]

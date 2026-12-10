from rim_sentinel import sibling


def finding(cls, what, path, tier="review"):
    return {"Tier": tier, "Class": cls, "What": what, "Where": "A::B", "Context": None, "File": path}


def test_titles_rank_older_items_of_the_same_creator():
    me = {"id": "9", "creator": "c", "created": 100, "title": "(1.6 Frozen)Crow Folk - Ashes Below"}
    items = [
        {"id": "1", "creator": "c", "created": 10, "title": "Light Furniture Pack", "subs": 60000},
        {"id": "2", "creator": "c", "created": 20, "title": "Crow Folk - Ashes Below", "subs": 38000},
        {"id": "3", "creator": "other", "created": 5, "title": "Crow Folk - Ashes Below", "subs": 1},
        {"id": "4", "creator": "c", "created": 200, "title": "Crow Folk 2", "subs": 1},    # newer than me
        {"id": "9", "creator": "c", "created": 100, "title": "itself", "subs": 0},
    ]
    assert [i["id"] for i in sibling.older_siblings(me, items)] == ["2", "1"]


def test_a_key_is_explained_only_when_every_file_behind_it_is_held():
    mine = {"1.6/Native/Core.dll": "a" * 40, "1.6/Assemblies/Main.dll": "b" * 40, "1.6/Assemblies/Wrap.dll": "c" * 40,
            "empty.dll": sibling.EMPTY}
    findings = [
        finding("native-binary", "native Windows binary", "1.6/Native/Core.dll"),
        finding("native", "P/Invoke Core!csmGetVersion", "1.6/Assemblies/Wrap.dll"),
        finding("native", "P/Invoke kernel32!LoadLibraryW", "1.6/Assemblies/Main.dll"),
        finding("native", "P/Invoke kernel32!LoadLibraryW", "1.6/Assemblies/Wrap.dll"),
        finding("network", "System.Net.Sockets.Socket::.ctor", "inside.zip/x.dll"),          # not in the manifest
        finding("secrets", "System.Security.Cryptography.ProtectedData::Unprotect", "empty.dll", tier="alert"),
    ]
    keys = ["native-binary|native Windows binary|core.dll", "native|P/Invoke core", "native|P/Invoke kernel32",
            "network|System.Net.Sockets.Socket", "secrets|System.Security.Cryptography.ProtectedData"]
    need = sibling.wanted(keys, findings, mine)
    assert set(need) == {"native-binary|native Windows binary|core.dll", "native|P/Invoke core",
                         "native|P/Invoke kernel32"}
    theirs = {"Main (2)": {"a" * 40, "c" * 40}, "Other (5)": {"c" * 40}}
    assert sibling.explain(need, theirs) == {
        "native-binary|native Windows binary|core.dll": ["Main (2)"],
        "native|P/Invoke core": ["Main (2)", "Other (5)"],
    }                                                          # kernel32 also comes from Main.dll, held nowhere
    assert sibling.matched_files(mine, theirs["Main (2)"]) == 2

from rim_sentinel import profile


def f(tier, cls, what, file="1.6/Assemblies/A.dll", where=None, context=None):
    return {"Tier": tier, "Class": cls, "What": what, "File": file, "Where": where, "Context": context}


def test_keys_are_coarse():
    assert profile.key_of(f("review", "network", "System.Net.Http.HttpClient::SendAsync")) == \
        "network|System.Net.Http.HttpClient"
    assert profile.key_of(f("review", "native", "P/Invoke Kernel32.dll!VirtualAlloc")) == "native|P/Invoke kernel32"
    assert profile.key_of(f("review", "load-file", "System.Reflection.Assembly::LoadFrom (referenced, no call found)")) \
        == "load-file|System.Reflection.Assembly"
    assert profile.key_of(f("note", "url", "Discord.GG")) == "url|discord.gg"
    assert profile.key_of(f("review", "long-base64", "428 chars")) == "long-base64"
    assert profile.key_of(f("review", "script-file", ".ps1 file", file="1.5/tools/Setup.ps1")) == \
        "script-file|.ps1 file|setup.ps1"


def test_script_hosts_are_keyed_by_engine():
    # A host used through more types in an update is no new capability; another engine is.
    p = profile.build([
        f("alert", "script-host", "PowerShell: System.Management.Automation.PowerShell::Create"),
        f("alert", "script-host", "PowerShell: System.Management.Automation.Runspaces.RunspaceFactory::CreateRunspace"),
        f("alert", "script-host", "PowerShell: System.Management.Automation", where="(string heap)"),
        f("alert", "script-host", "C# script: Mono.CSharp.Evaluator::Evaluate (referenced, no call found)"),
    ], [])
    assert p["keys"] == {"script-host|PowerShell": "alert", "script-host|C# script": "alert"}
    prev = profile.build([f("alert", "script-host", "Lua: MoonSharp.Interpreter.Script::DoString")], ["a.dll"])
    cur = profile.build([f("alert", "script-host", "Lua: MoonSharp.Interpreter.Table::Get"),
                         f("alert", "script-host", "Lua: NLua.Lua::DoString")], ["a.dll"])
    assert profile.diff(prev, cur)["alert"] == []
    assert profile.diff(prev, p | {"asm": ["a.dll"]})["alert"] == ["script-host|C# script", "script-host|PowerShell"]


def test_elevation_and_persistence_are_keyed_by_kind():
    # Another call or string of a kind already held is no new capability; another kind is.
    prev = profile.build([
        f("alert", "persistence", "scheduled task: schtasks"),
        f("alert", "elevation", "runas: runas", where="Guard.Program::RunElevated"),
    ], ["a.dll"])
    assert prev["keys"] == {"persistence|scheduled task": "alert", "elevation|runas": "alert"}
    cur = profile.build([
        f("alert", "persistence", "scheduled task: <BootTrigger"),
        f("alert", "persistence", "scheduled task: Microsoft.Win32.TaskScheduler.TaskService::.ctor (referenced, no call found)"),
        f("alert", "elevation", "runas: -Verb RunAs", file="1.6/tools/up.ps1"),
        f("alert", "elevation", "SYSTEM account: S-1-5-18"),
        f("alert", "persistence", "autostart: CurrentVersion\\Run"),
    ], ["a.dll"])
    assert profile.diff(prev, cur)["alert"] == ["elevation|SYSTEM account", "persistence|autostart"]


def test_notes_other_than_urls_are_left_out():
    assert profile.key_of(f("note", "emit", "System.Reflection.Emit.OpCodes::Call")) is None
    assert profile.key_of(f("note", "steam", "Steamworks.SteamUGC::GetItemState")) is None
    assert profile.key_of(f("note", "open-url", "System.Diagnostics.Process::Start (web address)")) is None


def test_highest_tier_wins():
    p = profile.build([
        f("review", "process", "System.Diagnostics.Process::Start"),
        f("alert", "process", "System.Diagnostics.Process::Start (shell command in the same method)"),
    ], [])
    assert p["keys"] == {"process|System.Diagnostics.Process": "alert"}


def test_version_folders_do_not_change_assembly_names():
    assert profile.assemblies(["1.6/Assemblies/Foo.dll", "1.7/Assemblies/foo.dll", "About/About.xml"]) == ["foo.dll"]


def test_baseline_reports_only_alerts():
    cur = profile.build([f("review", "network", "System.Net.WebClient::DownloadString"),
                         f("alert", "secrets", "System.Security.Cryptography.ProtectedData::Unprotect")], ["a.dll"])
    d = profile.diff(None, cur)
    assert d["baseline"] and d["alert"] == ["secrets|System.Security.Cryptography.ProtectedData"]
    assert d["review"] == [] and not d["first_code"]


def test_an_update_that_gains_network_and_a_host():
    prev = profile.build([f("note", "url", "github.com")], ["a.dll"])
    cur = profile.build([f("note", "url", "github.com"), f("note", "url", "evil.example"),
                         f("review", "network", "System.Net.WebClient::DownloadData")], ["a.dll", "b.dll"])
    d = profile.diff(prev, cur)
    assert d["review"] == ["network|System.Net.WebClient"]
    assert d["hosts"] == ["evil.example"]
    assert d["new_asm"] == ["b.dll"] and not d["first_code"]
    kinds = [k for k, _ in profile.events(d)]
    assert kinds == ["gain", "new-host", "new-assembly"]


def test_an_xml_mod_that_starts_shipping_a_dll():
    d = profile.diff(profile.build([], []), profile.build([], ["payload.dll"]))
    assert d["first_code"] and d["new_asm"] == []
    assert [k for k, _ in profile.events(d)] == ["first-code"]


def test_an_unchanged_capability_is_no_event():
    a = profile.build([f("review", "network", "System.Net.Http.HttpClient::GetAsync")], ["a.dll"])
    b = profile.build([f("review", "network", "System.Net.Http.HttpClient::PostAsync")], ["a.dll"])
    assert profile.events(profile.diff(a, b)) == []


def test_upload_keys_are_by_type():
    assert profile.key_of(f("review", "network-upload", "System.Net.Http.HttpClient::PostAsync")) == \
        "network-upload|System.Net.Http.HttpClient"
    assert profile.key_of(f("review", "file-upload",
                            "System.Net.WebClient::UploadData (reads local files in the same method)")) == \
        "file-upload|System.Net.WebClient"


def test_a_network_mod_that_starts_uploading_is_a_gain():
    prev = profile.build([f("review", "network", "System.Net.Http.HttpClient::GetAsync")], ["a.dll"])
    cur = profile.build([f("review", "network", "System.Net.Http.HttpClient::PostAsync"),
                         f("review", "network-upload", "System.Net.Http.HttpClient::PostAsync"),
                         f("review", "file-upload", "System.Net.Http.HttpClient::PostAsync "
                                                    "(reads local files in the same method)")], ["a.dll"])
    d = profile.diff(prev, cur)
    assert d["review"] == ["file-upload|System.Net.Http.HttpClient", "network-upload|System.Net.Http.HttpClient"]


def test_upload_keys_do_not_count_against_a_profile_made_before_them():
    # Stored before profiles recorded their rule set: it could not hold upload keys.
    prev = {"keys": {"network|System.Net.Http.HttpClient": "review"}, "asm": ["a.dll"]}
    cur = profile.build([f("review", "network", "System.Net.Http.HttpClient::PostAsync"),
                         f("review", "network-upload", "System.Net.Http.HttpClient::PostAsync"),
                         f("review", "process", "System.Diagnostics.Process::Start")], ["a.dll"])
    assert cur["rules"] == profile.RULES
    d = profile.diff(prev, cur)
    assert d["review"] == ["process|System.Diagnostics.Process"]
    assert profile.diff(cur, profile.build([], ["a.dll"]))["review"] == []


def test_an_alert_counts_against_a_profile_made_before_its_rule():
    # Alerts count on first sight, so a profile from an older rule set does not hide one, and a
    # process call it held at review is reported now that process calls are alerts.
    prev = {"keys": {"process|System.Diagnostics.Process": "review"}, "asm": ["a.dll"]}
    cur = profile.build([f("alert", "process", "System.Diagnostics.Process::Start"),
                         f("alert", "bundled-interpreter", "Python interpreter",
                           file="LocalEngine/runtime/python.exe")], ["a.dll", "python.exe"])
    assert profile.key_of(f("alert", "bundled-interpreter", "Python interpreter", file="x/python.exe")) == \
        "bundled-interpreter|Python interpreter|python.exe"
    d = profile.diff(prev, cur)
    assert d["alert"] == ["bundled-interpreter|Python interpreter|python.exe", "process|System.Diagnostics.Process"]


def test_samples_name_method_strings_and_file():
    fs = [f("review", "network", "System.Net.WebClient::DownloadData", where="X::Y", context="http://a | b")]
    s = profile.samples(fs, ["network|System.Net.WebClient"])
    assert s == {"network|System.Net.WebClient": [
        "System.Net.WebClient::DownloadData @ X::Y | http://a | b (1.6/Assemblies/A.dll)"]}


def test_a_fresh_items_first_version_reports_review_keys_too():
    cur = profile.build([f("review", "network", "System.Net.Sockets.TcpClient::.ctor"),
                         f("alert", "mining", "mining.subscribe"),
                         f("note", "url", "example.org")], ["a.dll"])
    old = profile.diff(None, cur)
    assert old["alert"] == ["mining|mining.subscribe"] and old["review"] == [] and old["hosts"] == []
    new = profile.diff(None, cur, new_item=True)
    assert new["baseline"] and new["review"] == ["network|System.Net.Sockets.TcpClient"]
    assert new["hosts"] == [] and new["new_asm"] == [] and not new["first_code"]
    assert profile.events(new) == [("alert", ["mining|mining.subscribe"]),
                                   ("gain", ["network|System.Net.Sockets.TcpClient"])]


def test_fresh_is_publication_to_upload_within_seven_days():
    day = 86400
    assert profile.fresh(100 * day, 100 * day)
    assert profile.fresh(100 * day, 107 * day)
    assert not profile.fresh(100 * day, 107 * day + 1)
    assert not profile.fresh(100 * day, 99 * day)      # uploaded before publication: clocks disagree
    assert not profile.fresh(None, 100 * day) and not profile.fresh(100 * day, None) and not profile.fresh(0, 5)

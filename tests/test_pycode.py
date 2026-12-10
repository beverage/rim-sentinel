"""Bytecode digests, read without unmarshalling, the same from every Python that reads them."""

import base64
import importlib.util
import json
import marshal
import subprocess
import sys
from pathlib import Path

import pytest

from rim_sentinel import pycode

# One snippet compiled by CPython 3.8 to 3.14 (tests/data/pycode_versions.jsonl): its marshal data,
# the digests pycode gave inside that release, and the digests of the snippet compiled under
# another file name ("moved") and with one constant changed ("changed").
FIXTURES = [json.loads(line) for line in (Path(__file__).parent / "data" / "pycode_versions.jsonl").read_text().splitlines()]


def pyc(code, magic=importlib.util.MAGIC_NUMBER):
    return magic + bytes(12) + marshal.dumps(code)


@pytest.mark.parametrize("row", FIXTURES, ids=[r["version"] for r in FIXTURES])
def test_each_release_reads_the_same_here_as_in_itself(row):
    body = base64.b64decode(row["b64"])
    assert pycode.digests(body, row["minor"]) == (row["full"], row["shape"])
    assert row["moved"] == [row["full"], row["shape"]]                    # the file name is not in it
    assert row["changed"][0] != row["full"] and row["changed"][1] != row["shape"]   # a constant is


def test_the_fixtures_cover_every_layout():
    assert sorted(r["minor"] for r in FIXTURES) == [8, 9, 10, 11, 12, 13, 14]


def test_instructions_alone_change_full_but_not_shape():
    code = compile("def f(a):\n    return a + 1\n", "m.py", "exec")
    f = next(c for c in code.co_consts if hasattr(c, "co_code"))
    other = code.replace(co_consts=tuple(f.replace(co_stacksize=f.co_stacksize + 1) if c is f else c
                                         for c in code.co_consts))
    a, b = pycode.read(pyc(code)), pycode.read(pyc(other))
    assert a["shape"] == b["shape"] and a["full"] != b["full"]
    assert a["minor"] == sys.version_info[1]


def test_lines_and_file_names_are_left_out_and_docstrings_are_not():
    one = compile('"""Doc."""\nX = 1\n', "a.py", "exec")
    two = compile('"""Doc."""\n\n\nX = 1\n', "elsewhere/b.py", "exec")
    three = compile('"""Other doc."""\nX = 1\n', "a.py", "exec")
    assert pycode.read(pyc(one)) == pycode.read(pyc(two))
    assert pycode.read(pyc(one))["shape"] != pycode.read(pyc(three))["shape"]


@pytest.mark.parametrize("data, why", [
    (b"not a pyc", "not a .pyc"),
    ((3000).to_bytes(2, "little") + b"\r\n" + bytes(12) + b"N", "names no Python"),
    (importlib.util.MAGIC_NUMBER + bytes(12) + b"N", "not a code object"),
    (importlib.util.MAGIC_NUMBER + bytes(12) + b"\xe9\x00", "cut short"),
    (importlib.util.MAGIC_NUMBER + bytes(12) + b"r\x05\x00\x00\x00", "back-reference"),
    (importlib.util.MAGIC_NUMBER + bytes(12) + b"Q", "not one bytecode holds"),
])
def test_what_is_not_bytecode_is_refused(data, why):
    with pytest.raises(pycode.PycError, match=why):
        pycode.read(data)


def test_a_cut_short_or_padded_pyc_is_refused():
    data = pyc(compile("X = 'some text'\n", "m.py", "exec"))
    with pytest.raises(pycode.PycError, match="cut short"):
        pycode.read(data[:-3])
    with pytest.raises(pycode.PycError, match="past the code object"):
        pycode.read(data + b"N")


def test_deep_nesting_is_refused_not_recursed():
    body = b"(" + b"\x01\x00\x00\x00(" * 300
    with pytest.raises(pycode.PycError, match="too deep"):
        pycode.walk(body, 11)


def test_compile_lib_digests_each_module_at_three_levels(tmp_path):
    lib = tmp_path / "Lib"
    (lib / "pkg").mkdir(parents=True)
    (lib / "test").mkdir()
    (lib / "mod.py").write_text('"""Doc."""\nassert True\nX = 1\n')
    (lib / "pkg/__init__.py").write_text("Y = 2\n")
    (lib / "bad.py").write_text("def (:\n")
    (lib / "test/test_mod.py").write_text("Z = 3\n")
    out = json.loads(subprocess.run([sys.executable, "-I", pycode.__file__, "compile", str(lib)],
                                    capture_output=True, check=True).stdout)
    assert sorted(out["levels"]) == ["0", "1", "2"]
    assert sorted(out["levels"]["0"]) == ["mod.pyc", "pkg/__init__.pyc"]      # tests and bad syntax left out
    mod = compile((lib / "mod.py").read_bytes(), "mod.py", "exec", dont_inherit=True, optimize=0)
    assert out["levels"]["0"]["mod.pyc"] == list(pycode.digests(marshal.dumps(mod), sys.version_info[1]))
    assert out["levels"]["0"]["mod.pyc"] != out["levels"]["2"]["mod.pyc"]    # -OO drops the docstring
    assert out["levels"]["0"]["pkg/__init__.pyc"] == out["levels"]["2"]["pkg/__init__.pyc"]

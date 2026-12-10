"""Python bytecode reduced to digests that two builds of one source share, read without
unmarshalling it.

PyInstaller packs the standard library modules Python needs to start into base_library.zip,
compiled on the build machine, so no upstream archive holds that file. Its modules can still be
held against CPython's own source: compiled by the same Python release at the same optimisation
level, a module gives the same code, apart from the source file's path and its line numbers.

read() takes a .pyc's bytes and returns two digests of its code. `full` covers each code
object's instructions, constants, names, variables, flags, stack size and exception table;
`shape` leaves out the instructions, the stack size and the exception table. File names, first
line numbers and line tables are in neither, except where the code itself holds a line number
(a class body's `__firstlineno__` since 3.13), which two builds of one file share. 3.14 moved
small integers out of the constants into the instructions (LOAD_SMALL_INT); their values are
lifted back into `shape`. Two releases of one minor version occasionally
compile one source to different instructions (3.11.0 and 3.11.12 differ in one list
comprehension in argparse), so a module whose `shape` matches and whose `full` does not can be
put down to the compiler when the compiler was not the exact release; a payload needs a name or
a constant the module lacks, which `shape` holds.

The marshal data is walked here, field by field, as CPython's marshal.c writes it (3.8 to 3.14),
and turned into plain tuples, strings and numbers: no code object or other complex value is ever
made from a stranger's bytes. The same walk digests the reference: `python pycode.py compile
LIBDIR` compiles a CPython Lib folder at optimisation levels 0, 1 and 2 with whatever Python
runs it and prints each module's digests as JSON, so both sides go through one canonical form.
That is also why this file keeps to syntax Python 3.8 reads.
"""

import hashlib
import json
import os
import struct
import sys

HEADER = 16             # a .pyc header since 3.7: magic, flags, then a date and size or a hash
MAX_OBJECTS = 2_000_000
MAX_DEPTH = 200
DIGEST = 24             # hex digits kept of each SHA-256

# Magic numbers by minor version, as Lib/importlib/_bootstrap_external.py lists them (alphas
# and betas included).
MAGIC = [(3400, 3420, 8), (3420, 3430, 9), (3430, 3450, 10), (3450, 3500, 11), (3500, 3550, 12),
         (3550, 3600, 13), (3600, 3650, 14)]

# 3.14 loads the integers 0 to 255 from the instruction's argument, not the constants.
LOAD_SMALL_INT = {14: 94}

# Folders of a CPython Lib tree that no frozen app imports from.
SKIP_DIRS = {"test", "tests", "idle_test", "site-packages", "__pycache__", "lib2to3", "idlelib", "turtledemo"}


class PycError(Exception):
    pass


def minor_of(magic):
    for lo, hi, minor in MAGIC:
        if lo <= magic < hi:
            return minor
    return None


class Code:
    __slots__ = ("extra", "shape")

    def __init__(self, shape, extra):
        self.shape, self.extra = shape, extra


def walk(data, minor, pos=0):
    """The marshalled value at data[pos:] as plain values; a code object becomes a Code."""
    refs = []
    state = {"pos": pos, "left": MAX_OBJECTS}

    def take(n):
        p = state["pos"]
        if n < 0 or p + n > len(data):
            raise PycError("marshal data cut short")
        state["pos"] = p + n
        return data[p:p + n]

    def i32():
        return struct.unpack("<i", take(4))[0]

    def length():
        n = i32()
        if n < 0 or n > len(data):
            raise PycError("marshal length out of range")
        return n

    def value(depth):
        state["left"] -= 1
        if state["left"] < 0 or depth > MAX_DEPTH:
            raise PycError("marshal data too large or too deep")
        b = take(1)[0]
        flag, t = b & 0x80, chr(b & 0x7F)
        if t == "r":
            k = i32()
            if not 0 <= k < len(refs) or refs[k] is None:
                raise PycError("marshal back-reference out of range")
            return refs[k]
        slot = None
        if flag:
            slot = len(refs)
            refs.append(None)
        v = body(t, depth)
        if slot is not None:
            refs[slot] = v
        return v

    def seq(n, depth):
        return tuple(value(depth + 1) for _ in range(n))

    def body(t, depth):
        if t == "N":
            return ("None",)
        if t == "T":
            return ("bool", True)
        if t == "F":
            return ("bool", False)
        if t == ".":
            return ("Ellipsis",)
        if t == "S":
            return ("StopIteration",)
        if t == "i":
            return ("int", i32())
        if t == "I":
            return ("int", struct.unpack("<q", take(8))[0])
        if t == "l":
            n = i32()
            if abs(n) > len(data):
                raise PycError("marshal length out of range")
            digits = struct.unpack(f"<{abs(n)}H", take(2 * abs(n)))
            return ("int", sum(d << (15 * k) for k, d in enumerate(digits)) * (-1 if n < 0 else 1))
        if t == "g":
            return ("float", struct.unpack("<d", take(8))[0].hex())
        if t == "f":
            return ("float", float(take(take(1)[0]).decode("ascii")).hex())
        if t == "y":
            re_, im = struct.unpack("<dd", take(16))
            return ("complex", re_.hex(), im.hex())
        if t == "x":
            re_ = float(take(take(1)[0]).decode("ascii"))
            im = float(take(take(1)[0]).decode("ascii"))
            return ("complex", re_.hex(), im.hex())
        if t == "s":
            return ("bytes", bytes(take(length())))
        if t in "zZ":
            return ("str", take(take(1)[0]).decode("latin-1"))
        if t in "aA":
            return ("str", take(length()).decode("latin-1"))
        if t in "ut":
            return ("str", take(length()).decode("utf-8", "surrogatepass"))
        if t == ")":
            return ("tuple", seq(take(1)[0], depth))
        if t == "(":
            return ("tuple", seq(length(), depth))
        if t == "[":
            return ("list", seq(length(), depth))
        if t in "<>":
            return ("set" if t == "<" else "frozenset", seq(length(), depth))
        if t == ":":
            return ("slice", seq(3, depth))
        if t == "{":
            items = []
            while True:
                if data[state["pos"]:state["pos"] + 1] == b"0":
                    take(1)
                    return ("dict", tuple(items))
                k = value(depth + 1)
                items.append((k, value(depth + 1)))
        if t == "c":
            return code(depth)
        raise PycError(f"marshal type {t!r} is not one bytecode holds")

    def code(depth):
        if minor >= 11:
            argcount, posonly, kwonly, stacksize, flags = (i32() for _ in range(5))
            ops, consts, names, localsplus, kinds = (value(depth + 1) for _ in range(5))
            value(depth + 1)                                    # file name
            name, qualname = value(depth + 1), value(depth + 1)
            i32()                                               # first line
            value(depth + 1)                                    # line table
            exceptions = value(depth + 1)
            shape = ("code", argcount, posonly, kwonly, flags, consts, names, localsplus, kinds, name, qualname)
            if minor in LOAD_SMALL_INT and isinstance(ops, tuple) and ops[0] == "bytes":
                op, b = LOAD_SMALL_INT[minor], ops[1]
                shape += (("small ints",) + tuple(b[i + 1] for i in range(0, len(b) - 1, 2) if b[i] == op),)
            return Code(shape, (ops, stacksize, exceptions))
        argcount, posonly, kwonly, nlocals, stacksize, flags = (i32() for _ in range(6))
        ops, consts, names, varnames, freevars, cellvars = (value(depth + 1) for _ in range(6))
        value(depth + 1)                                        # file name
        name = value(depth + 1)
        i32()                                                   # first line
        value(depth + 1)                                        # line table
        shape = ("code", argcount, posonly, kwonly, nlocals, flags, consts, names, varnames, freevars, cellvars, name)
        return Code(shape, (ops, stacksize))

    v = value(0)
    return v, state["pos"]


def canon(v, full):
    """A plain, ordered form of a walked value; `full` keeps each code object's instructions."""
    if isinstance(v, Code):
        out = tuple(canon(x, full) for x in v.shape)
        return out + tuple(canon(x, full) for x in v.extra) if full else out
    if isinstance(v, tuple) and v and v[0] in ("set", "frozenset"):
        return (v[0], tuple(sorted((canon(x, full) for x in v[1]), key=repr)))
    if isinstance(v, tuple):
        return tuple(canon(x, full) for x in v)
    return v


def digest(v):
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:DIGEST]


def digests(body, minor):
    """(full, shape) of marshalled code, as a .pyc holds it after its header."""
    v, end = walk(body, minor)
    if not isinstance(v, Code):
        raise PycError("not a code object")
    if end != len(body):
        raise PycError("data past the code object")
    return digest(canon(v, True)), digest(canon(v, False))


def read(data):
    """{"minor", "full", "shape"} for a .pyc's bytes; PycError when it cannot be read."""
    if len(data) < HEADER or data[2:4] != b"\r\n":
        raise PycError("not a .pyc")
    minor = minor_of(int.from_bytes(data[:2], "little"))
    if minor is None:
        raise PycError(f"magic number {int.from_bytes(data[:2], 'little')} names no Python from 3.8 to 3.14")
    full, shape = digests(data[HEADER:], minor)
    return {"minor": minor, "full": full, "shape": shape}


def read_member(data, minor):
    """{"minor", "full", "shape"} for a PyInstaller archive member: marshal code with no .pyc
    header, compiled by Python 3.`minor`, or a whole .pyc."""
    if data[2:4] == b"\r\n":
        return read(data)
    if minor is None:
        raise PycError("no .pyc header, and the archive names no Python")
    full, shape = digests(data, minor)
    return {"minor": minor, "full": full, "shape": shape}


def compile_lib(lib):
    """{"version", "levels": {"0": {"a/b.pyc": [full, shape]}, ...}} for the .py files under the
    CPython Lib folder `lib`, compiled by the Python running this."""
    import marshal
    import platform

    minor = sys.version_info[1]
    levels = {"0": {}, "1": {}, "2": {}}
    for root, dirs, files in os.walk(lib):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if not f.endswith(".py"):
                continue
            path = os.path.join(root, f)
            rel = os.path.relpath(path, lib).replace(os.sep, "/")
            with open(path, "rb") as fh:
                source = fh.read()
            for level, table in levels.items():
                try:
                    code = compile(source, rel, "exec", dont_inherit=True, optimize=int(level))
                except (SyntaxError, ValueError):
                    break
                table[rel[:-3] + ".pyc"] = list(digests(marshal.dumps(code), minor))
    return {"version": platform.python_version(), "levels": levels}


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "compile":
        sys.exit("usage: pycode.py compile LIBDIR")
    json.dump(compile_lib(sys.argv[2]), sys.stdout)

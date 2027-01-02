#!/usr/bin/env python3
"""
68HC16 decompiler tests on small assembled programs.

Decompiles the routines in programs/routines.asm, then runs the decompiler's own
result (its final p-code, which the C text is printed from) on concrete inputs
and compares memory with what the CPU16 Reference Manual (CPU16RM) says the
routine does. A value the decompiler lost track of (unaff_, extraout_, in_stack_
and the like) counts as unknown, and unknown never matches.

Expected results come from the manual, never from Ghidra. Needs a Ghidra install
with this module, like run_disasm_tests.py:

    GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_program_tests.py [-v] [NAME ...]
    python3 tests/run_program_tests.py --assemble /path/to/m68hc16-asm   # rebuild the .s19

KNOWN, KNOWN_IN_MODE and KNOWN_BEFORE_12_2 list routines that are expected to fail, with the reason. They are
reported but do not fail the run; one that starts passing does, so the list
cannot go stale.

Exit codes: 0 = as expected (or skipped), 1 = mismatch, 2 = setup error, or no
Ghidra with --no-allow-skip.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from run_disasm_tests import SCRIPTS_DIR, find_headless

PROGRAM = Path(__file__).resolve().parent / "programs" / "routines.asm"
LANGUAGES = ["default", "JTEC"]
MODES = ["open", "saved"]                # called subroutines without and with a saved signature
IN, OUT = 0x4100, 0x4000
STACK_TOP = 0x3F00                       # SK:SP at the entry of the routine under test
MB = 0xFFFFF
WORDS = [0x0000, 0x0001, 0x1234, 0x7FFF, 0x8000, 0xA55A, 0xFFFF]


# --- Expected results, from CPU16RM. A model maps the words at IN.. to {address: byte value} ---

def words(addr, *values):
    return {addr + 2 * i + j: b for i, v in enumerate(values) for j, b in enumerate(v.to_bytes(2, "big"))}


def signed(x):
    return x - 0x10000 if x & 0x8000 else x


def rounded_fmuls(e, d):
    """FMULS: E:D = (E * D) << 1, C = D15. ADCE #0 then adds C to E (CPU16RM 6, FMULS)."""
    product = signed(e) * signed(d) << 1 & 0xFFFFFFFF
    return words(OUT, (product >> 16) + (product >> 15 & 1) & 0xFFFF)


def mul_div(e, d, x):
    """EMUL: E:D = E * D. EDIV: IX = E:D / IX, D = remainder."""
    return words(OUT, *divmod(e * d, x))


def same(*v):
    return words(OUT, *v)


ONE = [(w,) for w in WORDS]
TWO = list(zip(WORDS, WORDS[3:] + WORDS[:3]))
FOUR = [(0x1234, 0x5678, 0x9ABC, 0xDEF1)]
# Stack rules used below (CPU16RM 6, PSHM/PULM/PSHA/PULA/TSX/JSR/RTS; Table 5-28):
#   a word push stores at SP, then SP -= 2; a word pull is SP += 2, then a read at SP
#   a byte push stores at SP + 1, then SP -= 1; a byte pull reads at SP + 2, then SP += 1
#   PSHM pushes D, E, IX, IY, IZ, K, CCR in that order; PULM pulls in the reverse order
#   TSX/TSY/TSZ give SP + 2, the last stacked word; JSR/BSR/LBSR stack 4 bytes
# name -> (inputs, model)
CASES = {
    "COPY": (ONE, same),
    "BRANCH": (TWO, lambda a, b: words(OUT, min(a, b))),
    "LOOP": ([(0x0000,), (0x0100,), (0x0700,)], lambda a: words(OUT, 3 * (a >> 8))),
    "SAVE_D": (ONE, same),
    "SAVE_JSR": (ONE, same),
    "SAVE_LBSR": (ONE, same),
    "SAVE_LOCAL": (ONE, same),
    "SAVE_ALL": (FOUR, same),
    "CALLEE_D": (ONE, same),
    "CALL_RET": (ONE, lambda a: words(OUT, a << 1 & 0xFFFF)),
    "SAVE_K": (ONE, lambda a: {0x20010: a >> 8}),
    "PSHM_DE": (TWO, lambda d, e: words(OUT, e)),
    "PULM_DE": (TWO, same),
    "BYTE_A": (ONE, lambda a: {OUT: a >> 8}),
    "BYTE_SWAP": (ONE, lambda a: words(OUT, (a << 8 | a >> 8) & 0xFFFF)),
    "BYTES_WORD": (ONE, same),
    "WORD_BYTES": (ONE, same),
    "WORD_BYTE_WORD": (TWO, lambda a, b: {**words(OUT, a), OUT + 2: b >> 8}),
    "SAVE_LOOP": ([(0x0100,), (0x0300,), (0xFF00,)], lambda a: words(OUT, a >> 8)),
    "TSX_READ": (ONE, same),
    "TSY_READ": (ONE, same),
    "TSZ_READ": (ONE, same),
    "TSX_WRITE": (ONE, same),
    "TSX_LOCAL": (ONE, same),
    "TXS_UNWIND": (ONE, same),
    "ARG_WORD": (ONE, same),
    "ARG_BYTE": (ONE, lambda a: {OUT: a >> 8}),
    "ARG_TWO": (TWO, lambda a, b: words(OUT, b - a & 0xFFFF)),
    "SKIP_REST": (ONE, same),
    "ROUND_FMULS": ([(0x4000, 0x4000), (0x7FFF, 0x7FFF), (0x8000, 0x7FFF), (0x0001, 0x4000),
                     (0x0001, 0x3FFF), (0xFFFF, 0x4000), (0x1234, 0xC321)], rounded_fmuls),
    "MUL_DIV": ([(0x1234, 0x0010, 0x0100), (0xFFFF, 0x0002, 0x0003), (0x8000, 0x0001, 0xFFFF)], mul_div),
    "BANK_EXT_Z": ([()], lambda: {0x10000: 0x5A, 0x10001: 0xA5, 0x10002: 0xA5}),
    "BANK_X_UP": (ONE, lambda a: {0x30002: a >> 8}),
    "BANK_X_DOWN": (ONE, lambda a: {0x2FFFE: a >> 8}),
    "BANK_TBEK": (ONE, lambda a: {0x10003: a >> 8}),
    "SUM_STR": ([()], lambda: words(OUT, sum(b"CPU16"))),
}
# Bank registers set as analyst context (Set Register Values), as the README describes.
CONTEXT = {"BANK_EXT_Z": (1, 0)}         # name -> (ctxEK, ctxZK); others 0, 0

PSHM_ORDER = "PSHM/PULM move the registers of one instruction in the reverse of the manual's order"
BYTE_STACK = "PSHA/PSHB/PULA/PULB move SP by 2; the CPU moves it by 1"
STACK_INDEX = ("pushes store at SP-2, not SP, and the decompiler cannot see that XK:IX (YK:IY) "
               "is the stack pointer")
KNOWN = {
    "PSHM_DE": PSHM_ORDER,
    "PULM_DE": PSHM_ORDER,
    "BYTES_WORD": BYTE_STACK,
    "WORD_BYTES": BYTE_STACK,
    "TSX_READ": STACK_INDEX,
    "TSY_READ": STACK_INDEX,
    "TSX_WRITE": STACK_INDEX,
    "TXS_UNWIND": STACK_INDEX,
    "ARG_WORD": STACK_INDEX,
    "ARG_BYTE": STACK_INDEX,
    "ARG_TWO": STACK_INDEX,
    "TSZ_READ": "as TSX_READ, and the bank of ,Z comes from ctxZK, not from the ZK that TSZ loads",
    "SKIP_REST": "Ghidra assumes that a call returns to the next instruction",
    "BANK_TBEK": "the bank of extended addresses comes from ctxEK, not from the EK that TBEK loads",
}
# Known in one mode only.
KNOWN_IN_MODE = {
    "open": {"SUM_STR": "the decompiler does not notice at the call that ADDCH takes an argument in B"},
    "saved": {},
}
# Ghidra bug 9511, fixed in 12.2: when D is split into A and B, a live A can become 0.
KNOWN_BEFORE_12_2 = {"SAVE_LOOP": "Ghidra bug 9511: A becomes 0, so the loop looks endless"}


# --- Running the decompiler's p-code ---

class Lost(Exception):
    """The decompiled code cannot be followed further."""


def mask(size):
    return (1 << 8 * size) - 1


def sx(value, size):
    return value - (1 << 8 * size) if value >> 8 * size - 1 & 1 else value


def binary(fn):
    return lambda a, b, n, m: fn(a, b)


def both_signed(fn):
    return lambda a, b, n, m: fn(sx(a, n), sx(b, m))


def sdivrem(a, b):
    q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
    return q, a - q * b


# (a, b, size of a, size of b) -> result, before truncation to the output size
ALU = {
    "COPY": lambda a, b, n, m: a, "CAST": lambda a, b, n, m: a, "INT_ZEXT": lambda a, b, n, m: a,
    "INT_SEXT": lambda a, b, n, m: sx(a, n), "INT_NEGATE": lambda a, b, n, m: ~a,
    "INT_2COMP": lambda a, b, n, m: -a, "BOOL_NEGATE": lambda a, b, n, m: 1 - a,
    "INT_ADD": binary(lambda a, b: a + b), "INT_SUB": binary(lambda a, b: a - b),
    "INT_MULT": binary(lambda a, b: a * b), "INT_DIV": binary(lambda a, b: a // b),
    "INT_REM": binary(lambda a, b: a % b), "INT_AND": binary(lambda a, b: a & b),
    "INT_OR": binary(lambda a, b: a | b), "INT_XOR": binary(lambda a, b: a ^ b),
    "BOOL_AND": binary(lambda a, b: a & b), "BOOL_OR": binary(lambda a, b: a | b),
    "BOOL_XOR": binary(lambda a, b: a ^ b), "INT_LEFT": binary(lambda a, b: a << b),
    "INT_RIGHT": binary(lambda a, b: a >> b), "INT_SRIGHT": lambda a, b, n, m: sx(a, n) >> b,
    "INT_EQUAL": binary(lambda a, b: a == b), "INT_NOTEQUAL": binary(lambda a, b: a != b),
    "INT_LESS": binary(lambda a, b: a < b), "INT_LESSEQUAL": binary(lambda a, b: a <= b),
    "INT_SLESS": both_signed(lambda a, b: a < b), "INT_SLESSEQUAL": both_signed(lambda a, b: a <= b),
    "INT_SDIV": both_signed(lambda a, b: sdivrem(a, b)[0]), "INT_SREM": both_signed(lambda a, b: sdivrem(a, b)[1]),
    "INT_CARRY": lambda a, b, n, m: a + b > mask(n),
    "INT_SCARRY": lambda a, b, n, m: sx(a + b & mask(n), n) != sx(a, n) + sx(b, n),
    "INT_SBORROW": lambda a, b, n, m: sx(a - b & mask(n), n) != sx(a, n) - sx(b, n),
    "SUBPIECE": lambda a, b, n, m: a >> 8 * b, "PIECE": lambda a, b, n, m: a << 8 * m | b,
    "PTRSUB": binary(lambda a, b: a + b),
}


# A value is (bits, unknown): "unknown" has a 1 for each bit that is not known. Moving
# bits around keeps the known ones; arithmetic on any unknown bit gives an unknown result.
MOVES = {"COPY", "CAST", "INT_ZEXT", "SUBPIECE", "PIECE", "INT_LEFT", "INT_RIGHT"}


def evaluate(name, a, b, n, m, out_size):
    (av, au), (bv, bu) = a, b
    if name in ("INT_AND", "INT_OR"):
        value = ALU[name](av, bv, n, m)
        decided = (~av & ~au | ~bv & ~bu) if name == "INT_AND" else (av & ~au | bv & ~bu)
        unknown = (au | bu) & ~decided
    elif not au and not bu:
        value, unknown = int(ALU[name](av, bv, n, m)), 0
    elif name in MOVES and (name == "PIECE" or not bu):
        value, unknown = ALU[name](av, bv, n, m), ALU[name](au, bu if name == "PIECE" else bv, n, m)
    else:
        value, unknown = 0, mask(out_size)
    unknown &= mask(out_size)
    return value & mask(out_size) & ~unknown, unknown


class Varnode:
    def __init__(self, text):
        self.space, offset, size, *rest = text.split(",")
        self.offset, self.size = int(offset), int(size)
        self.id = rest[0] if rest else "-"


class Function:
    def __init__(self, name):
        self.name, self.error, self.c = name, None, ""
        self.params, self.blocks = [], {}


def parse_dump(text):
    modes, registers, functions, block = {}, {}, None, None
    for line in text.splitlines():
        kind, *f = line.split("|", 2) if line.startswith(("c|", "error|")) else line.split("|")
        if kind == "register":
            registers[f[0]] = int(f[1])
        elif kind == "mode":
            functions = modes[f[0]] = {}
        elif kind == "function":
            fn = functions[int(f[1], 16)] = Function(f[0])
        elif kind == "error":
            fn.error = "|".join(f)
        elif kind == "c":
            fn.c = "|".join(f)
        elif kind == "param":
            fn.params.append([Varnode(v) for v in f[0].split()])
        elif kind == "block":
            block = fn.blocks[int(f[0])] = ([int(x) for x in f[1].split()], [int(x) for x in f[2].split()], [])
        elif kind == "op":
            block[2].append((f[0], Varnode(f[1]) if f[1] else None, [Varnode(v) for v in f[2].split()]))
    return modes, registers


def join(data):
    """Big-endian bytes (None = unknown) to a value."""
    return (int.from_bytes(bytes(b or 0 for b in data), "big"),
            int.from_bytes(bytes(0xFF if b is None else 0 for b in data), "big"))


def split(value, size):
    pairs = zip(value[0].to_bytes(size, "big"), value[1].to_bytes(size, "big"))
    return [None if unknown else byte for byte, unknown in pairs]


class Machine:
    """Memory shared by the routine and its callees. Unknown bytes are None or absent."""

    def __init__(self, functions, registers, image):
        self.functions, self.registers, self.mem = functions, registers, dict(image)
        self.steps = 0

    def load(self, addr, size):
        return join([self.mem.get(addr + i & MB) for i in range(size)])

    def store(self, addr, size, value):
        for i, byte in enumerate(split(value, size)):
            self.mem[addr + i & MB] = byte

    def call(self, entry, args, sp):
        fn = self.functions.get(entry)
        if fn is None or fn.error:
            raise Lost(f"no decompiled function at {entry:X}: {fn.error if fn else ''}")
        if sp < STACK_TOP - 0x800:
            raise Lost("runaway recursion")
        # Bank registers are 0 after reset; every other register is unknown.
        regs = {self.registers["SSP"] + i: b for i, b in enumerate(sp.to_bytes(3, "big"))}
        regs.update({self.registers[bank]: 0 for bank in ("EK", "XK", "YK", "ZK")})
        for i, param in enumerate(fn.params):
            size = sum(v.size for v in param)
            value = args[i] if i < len(args) else (0, mask(size))
            data = split((value[0] & mask(size), value[1] & mask(size)), size)
            for v in param:                                # most significant piece first
                target, base = (self.mem, sp) if v.space == "stack" else (regs, 0)
                for j in range(v.size):
                    target[base + v.offset + j] = data.pop(0)
        return Frame(self, fn, sp, regs).run()


class Frame:
    def __init__(self, machine, fn, sp, regs):
        self.m, self.fn, self.sp, self.regs, self.env = machine, fn, sp, regs, {}
        for _, _, ops in fn.blocks.values():               # values at function entry
            for _, _, inputs in ops:
                for v in inputs:
                    if v.id.startswith("i"):
                        self.env[v.id] = self.initial(v)

    def initial(self, v):
        if v.space == "register":
            return join([self.regs.get(v.offset + i) for i in range(v.size)])
        return self.memory(v)

    def memory(self, v):
        if v.space not in ("ram", "stack"):
            return 0, mask(v.size)
        return self.m.load(self.address(v), v.size)

    def address(self, v):
        return v.offset + (self.sp if v.space == "stack" else 0) & MB

    def read(self, v):
        if v.space == "const":
            return v.offset & mask(v.size), 0
        return self.env.get(v.id, (0, mask(v.size)))

    def write(self, v, value, to_memory=True):
        value = tuple(x & mask(v.size) for x in value)
        self.env[v.id] = value
        if to_memory and v.space in ("ram", "stack"):
            self.m.store(self.address(v), v.size, value)

    def pointer(self, v):
        addr, unknown = self.read(v)
        if unknown:
            raise Lost("access through an unknown pointer")
        return addr & MB

    def count_step(self):
        self.m.steps += 1
        if self.m.steps > 100000:
            raise Lost("endless loop")

    def run(self):
        index, previous = min(self.fn.blocks), None
        while True:
            self.count_step()                              # a block of an endless loop can be empty
            outs, ins, ops = self.fn.blocks[index]
            phis = [(o, self.read(i[ins.index(previous)])) for n, o, i in ops if n == "MULTIEQUAL"]
            for out, value in phis:
                self.write(out, value, to_memory=False)
            pending, taken = [], 0
            for name, out, inputs in ops:
                if name == "MULTIEQUAL":
                    continue
                self.count_step()
                if name.startswith("INDIRECT"):            # listed just before the op that causes it
                    pending.append((name, out, inputs[0]))
                    continue
                if name == "RETURN":
                    return self.read(inputs[1]) if len(inputs) > 1 else (0, mask(4))
                if name == "CBRANCH":
                    cond, unknown = self.read(inputs[1])
                    if unknown:
                        raise Lost("branch on an unknown value")
                    taken = int(cond != 0)
                elif name != "BRANCH":
                    self.step(name, out, inputs)
                for kind, v, old in pending:
                    # The C text goes on using the same variable, or shows a new extraout_ one.
                    value = self.read(old) if kind == "INDIRECT_SAME" else self.memory(v)
                    self.write(v, value, to_memory=False)
                pending = []
            if not outs:
                raise Lost("code ends without a return")
            previous, index = index, outs[taken]

    def step(self, name, out, inputs):
        if name == "CALL":
            args = [self.read(v) for v in inputs[1:]]
            result = self.m.call(inputs[0].offset, args, self.sp - 0x100)
            if out:
                self.write(out, result)
        elif name == "LOAD":
            self.write(out, self.m.load(self.pointer(inputs[1]), out.size))
        elif name == "STORE":
            self.m.store(self.pointer(inputs[1]), inputs[2].size, self.read(inputs[2]))
        elif name == "PTRADD":
            offset = evaluate("INT_MULT", self.read(inputs[1]), self.read(inputs[2]), 4, 4, out.size)
            self.write(out, evaluate("INT_ADD", self.read(inputs[0]), offset, out.size, out.size, out.size))
        elif name in ALU:
            a, b = ([self.read(v) for v in inputs] + [(0, 0)])[:2]
            self.write(out, evaluate(name, a, b, inputs[0].size, inputs[-1].size, out.size))
        else:
            raise Lost(f"{name} is not supported by this test")


# --- Harness ---

def read_s19(path):
    image = {}
    for line in path.read_text().split():
        width = {"S1": 2, "S2": 3, "S3": 4}.get(line[:2])
        if width:
            data = bytes.fromhex(line[2:])
            if sum(data) & 0xFF != 0xFF:
                raise RuntimeError(f"bad checksum: {line}")
            addr = int.from_bytes(data[1:1 + width], "big")
            image.update({addr + i: b for i, b in enumerate(data[1 + width:-1])})
    return image


def entry_points():
    found = re.findall(r"^\s+ORG\s+\$([0-9A-F]+)\s*\n(\w+):", PROGRAM.read_text(), re.M)
    return {name: int(addr, 16) for addr, name in found}


def decompile(headless, language, image, work):
    base = min(image)
    blob = bytes(image.get(a, 0xFF) for a in range(base, max(image) + 1))
    binary_file, out = work / f"{language}.bin", work / f"{language}.txt"
    binary_file.write_bytes(blob)
    project = work / f"project_{language}"
    project.mkdir()
    specs = []
    for name, entry in entry_points().items():
        if name != "TEXT":
            ek, zk = CONTEXT.get(name, (0, 0))
            specs.append(f"{name}:{entry:x}:{'test' if name in CASES else 'sub'}:{ek:x}:{zk:x}")
    res = subprocess.run(
        [str(headless), str(project), "HC16Test", "-import", str(binary_file),
         "-processor", f"68HC16:BE:24:{language}", "-loader", "BinaryLoader",
         "-loader-baseAddr", hex(base), "-scriptPath", str(SCRIPTS_DIR),
         "-postScript", "DumpHighPcode.java", str(out), *specs,
         "-noanalysis", "-deleteProject"], capture_output=True, text=True)
    if not out.exists():
        raise RuntimeError(f"DumpHighPcode produced no output\n{res.stdout[-3000:]}\n{res.stderr[-3000:]}")
    return parse_dump(out.read_text())


def check(functions, registers, image, name, entry):
    """Return None, or a description of the first input that gives a wrong result."""
    inputs, model = CASES[name]
    for values in inputs:
        machine = Machine(functions, registers, {**image, **words(IN, *values)})
        given = " ".join(f"{v:04X}" for v in values) or "none"
        try:
            machine.call(entry, [], STACK_TOP)
        except Lost as e:
            return f"input {given}: {e}"
        for addr, want in model(*values).items():
            got = machine.mem.get(addr)
            if got != want:
                shown = "unknown" if got is None else f"{got:02X}"
                return f"input {given}: byte at {addr:05X} is {shown}, expected {want:02X}"
    return None


def assemble(assembler):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([assembler, str(PROGRAM), "-o", tmp, "--no-obj", "--no-lst"], check=True)
        built = next(Path(tmp).glob("*.[sS]19"))
        PROGRAM.with_suffix(".s19").write_text(built.read_text())
    print(f"wrote {PROGRAM.with_suffix('.s19')}")


def ghidra_version(headless):
    text = (headless.parents[1] / "Ghidra" / "application.properties").read_text()
    return tuple(int(n) for n in re.search(r"^application\.version=(\d+)\.(\d+)", text, re.M).groups())


def main():
    args = sys.argv[1:]
    if args[:1] == ["--assemble"]:
        assemble(args[1])
        return 0
    entries, image = entry_points(), read_s19(PROGRAM.with_suffix(".s19"))
    if missing := set(CASES) - set(entries):
        sys.exit(f"no entry point in {PROGRAM.name} for {sorted(missing)}")
    headless = find_headless()
    if headless is None:
        print("SKIP: GHIDRA_INSTALL_DIR is not set or has no analyzeHeadless")
        return 2 if "--no-allow-skip" in args else 0
    if ghidra_version(headless) < (12, 2):
        KNOWN_IN_MODE["saved"].update(KNOWN_BEFORE_12_2)
    chosen = [a for a in args if not a.startswith("-")] or list(CASES)
    work = Path(tempfile.mkdtemp(prefix="hc16_program_"))
    try:
        with ThreadPoolExecutor() as pool:
            dumps = list(pool.map(lambda lang: decompile(headless, lang, image, work), LANGUAGES))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    count = dict.fromkeys(("ok", "known", "FAIL", "FIXED"), 0)
    for language, (modes, registers) in zip(LANGUAGES, dumps):
        for mode in MODES:
            for name in chosen:
                reason = KNOWN.get(name) or KNOWN_IN_MODE[mode].get(name)
                problem = check(modes[mode], registers, image, name, entries[name])
                state = ("known" if reason else "FAIL") if problem else ("FIXED" if reason else "ok")
                count[state] += 1
                print(f"{state:5} {language:8} {mode:5} {name:15} {reason or ''}".rstrip())
                if problem and (state == "FAIL" or "-v" in args):
                    print(f"      {problem}")
                if state == "FAIL" or "-v" in args:
                    print(f"      {modes[mode][entries[name]].c}")
    print(f"\n{count['ok']} passed, {count['known']} known failures, {count['FAIL']} failed, "
          f"{count['FIXED']} fixed (remove from KNOWN)")
    return 1 if count["FAIL"] or count["FIXED"] else 0


if __name__ == "__main__":
    sys.exit(main())

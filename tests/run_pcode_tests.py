#!/usr/bin/env python3
"""
68HC16 p-code semantics tests.

Compiles 68HC16.slaspec, executes the p-code of individual instructions in a
small interpreter, and compares registers, flags and effective addresses with
reference models written from the CPU16 Reference Manual (CPU16RM). This covers
what the disassembly-text harness (run_disasm_tests.py) cannot see.

Needs no Ghidra install; pypcode bundles Ghidra's SLEIGH compiler and decoder:

    pip install -r tests/requirements-pcode.txt
    python3 tests/run_pcode_tests.py

Exit codes: 0 = all pass, 1 = mismatch, 2 = setup error.
"""

import itertools
import random
import shutil
import subprocess
import sys
import tempfile
import zlib
from xml.etree import ElementTree
from pathlib import Path

try:
    import pypcode
except ImportError:
    sys.exit("pypcode is required: pip install -r tests/requirements-pcode.txt")

LANG_DIR = Path(__file__).resolve().parent.parent / "MC68HC16Z3/data/languages"
LANGUAGE_ID = "68HC16:BE:24:default"      # ctxEK = ctxZK = 0
MB = 0xFFFFF
EDGE = [0, 1, 2, 3, 4, 0x100, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF]
rng = random.Random(16)
FLAG_BITS = {"H": 13, "N": 11, "Z": 10, "V": 9, "C": 8}


def signed(x, bits=16):
    return x - (1 << bits) if x >> (bits - 1) & 1 else x


class Cpu:
    """Runs one instruction at a time; memory accesses are logged in .accesses."""

    def __init__(self, lang_dir):
        arch = pypcode.Arch("68HC16", str(lang_dir / "68HC16.ldefs"))
        lang = next(l for l in arch.languages if l.id == LANGUAGE_ID)
        self.ctx = pypcode.Context(lang)
        self.regs = {n: (v.offset, v.size) for n, v in self.ctx.registers.items()}
        self.cache = {}
        self.reset()

    def reset(self, **regs):
        self.reg, self.mem, self.tmp = bytearray(512), {}, {}
        for name, value in regs.items():
            off, size = self.regs[name]
            self.reg[off:off + size] = value.to_bytes(size, "big")

    def __getitem__(self, name):
        if name in FLAG_BITS:
            return self["CCR"] >> FLAG_BITS[name] & 1
        off, size = self.regs[name]
        return int.from_bytes(self.reg[off:off + size], "big")

    def poke(self, addr, value, size):
        for i, byte in enumerate(value.to_bytes(size, "big")):
            self.mem[addr + i] = byte

    def _read(self, v):
        space = v.space.name
        if space == "const":
            return v.offset & ((1 << 8 * v.size) - 1)
        if space == "register":
            return int.from_bytes(self.reg[v.offset:v.offset + v.size], "big")
        store = self.tmp if space == "unique" else self.mem
        return int.from_bytes(bytes(store.get(v.offset + i, 0) for i in range(v.size)), "big")

    def _write(self, v, value):
        data = (value & ((1 << 8 * v.size) - 1)).to_bytes(v.size, "big")
        if v.space.name == "register":
            self.reg[v.offset:v.offset + v.size] = data
        else:
            store = self.tmp if v.space.name == "unique" else self.mem
            for i, byte in enumerate(data):
                store[v.offset + i] = byte

    def run(self, code):
        """Execute one instruction (hex string)."""
        if code not in self.cache:
            block = self.ctx.translate(bytes.fromhex(code), 0x1000, max_instructions=1)
            size = next(o for o in block.ops if o.opcode.name == "IMARK").inputs[0].size
            if size != len(code) // 2:
                raise RuntimeError(f"{code}: decoded {size} bytes")
            self.cache[code] = block.ops
        ops, pc = self.cache[code], 0
        self.accesses, self.target = [], None
        while pc < len(ops):
            op, name = ops[pc], ops[pc].opcode.name
            pc += 1
            if name == "IMARK":
                continue
            args = op.inputs
            if name in ("CALLIND", "BRANCHIND"):
                self.target = self._read(args[0])
            elif name in ("BRANCH", "CBRANCH"):
                if name == "BRANCH" or self._read(args[1]):
                    if args[0].space.name != "const":
                        self.target = args[0].offset
                        return
                    pc += signed(args[0].offset & 0xFFFFFFFF, 32) - 1
            elif name == "LOAD":
                addr, size = self._read(args[1]), op.output.size
                self.accesses.append(addr)
                self._write(op.output, int.from_bytes(
                    bytes(self.mem.get(addr + i, 0) for i in range(size)), "big"))
            elif name == "STORE":
                addr = self._read(args[1])
                self.accesses.append(addr)
                self.poke(addr, self._read(args[2]), args[2].size)
            else:
                self._write(op.output, self._alu(name, args))

    def _alu(self, name, args):
        a = self._read(args[0])
        b = self._read(args[1]) if len(args) > 1 else 0
        bits = 8 * args[0].size
        sa, sb, top = signed(a, bits), signed(b, bits), 1 << (bits - 1)
        if name in ("INT_SDIV", "INT_SREM"):
            q = abs(sa) // abs(sb) * (1 if (sa < 0) == (sb < 0) else -1)
            return q if name == "INT_SDIV" else sa - q * sb
        return int({
            "COPY": lambda: a, "INT_ZEXT": lambda: a, "INT_SEXT": lambda: sa,
            "INT_ADD": lambda: a + b, "INT_SUB": lambda: a - b, "INT_MULT": lambda: a * b,
            "INT_DIV": lambda: a // b, "INT_REM": lambda: a % b,
            "INT_AND": lambda: a & b, "INT_OR": lambda: a | b, "INT_XOR": lambda: a ^ b,
            "INT_NEGATE": lambda: ~a, "INT_2COMP": lambda: -a,
            "BOOL_AND": lambda: a & b, "BOOL_OR": lambda: a | b, "BOOL_XOR": lambda: a ^ b,
            "BOOL_NEGATE": lambda: 1 - a,
            "INT_LEFT": lambda: a << b, "INT_RIGHT": lambda: a >> b, "INT_SRIGHT": lambda: sa >> b,
            "SUBPIECE": lambda: a >> 8 * b,
            "INT_EQUAL": lambda: a == b, "INT_NOTEQUAL": lambda: a != b,
            "INT_LESS": lambda: a < b, "INT_LESSEQUAL": lambda: a <= b,
            "INT_SLESS": lambda: sa < sb, "INT_SLESSEQUAL": lambda: sa <= sb,
            "INT_CARRY": lambda: a + b >= 2 * top,
            "INT_SCARRY": lambda: not -top <= sa + sb < top,
            "INT_SBORROW": lambda: not -top <= sa - sb < top,
        }[name]())


# --- Test cases: each generator runs instructions and yields (description, got, expected) ---

def pairs(extra):
    yield from itertools.product(EDGE, EDGE)
    for _ in range(extra):
        yield rng.getrandbits(16), rng.getrandbits(16)


def pick(cpu, expected):
    return {k: cpu[k] for k in expected}


def multiply(cpu, code, is_signed, shift):
    for e, d in pairs(1000):
        ccr = rng.choice([0, 0xFF00])
        cpu.reset(E=e, D=d, CCR=ccr)
        cpu.run(code)
        p = (signed(e) * signed(d) if is_signed else e * d) << shift & 0xFFFFFFFF
        exp = dict(E=p >> 16, D=p & 0xFFFF, N=p >> 31, Z=int(p == 0), C=p >> 15 & 1,
                   V=int(e == d == 0x8000) if shift else int(ccr != 0))
        yield f"E={e:04X} D={d:04X}", pick(cpu, exp), exp


def round_after_multiply(cpu, code, is_signed, shift):
    """The documented idiom: multiply, then ADCE #0 rounds the high word."""
    for e, d in pairs(300):
        if shift and e == d == 0x8000:
            continue
        cpu.reset(E=e, D=d)
        cpu.run(code)
        cpu.run("37330000")
        p = (signed(e) * signed(d) if is_signed else e * d) << shift
        exp = dict(E=(p + 0x8000) >> 16 & 0xFFFF)
        yield f"E={e:04X} D={d:04X}", pick(cpu, exp), exp


def ediv(cpu):
    """Overflow and divide-by-zero results are undefined or trap; not tested."""
    for d, x in pairs(1000):
        x = x or 3
        e = rng.randrange(x)
        cpu.reset(E=e, D=d, IX=x)
        cpu.run("3728")
        q, r = divmod(e << 16 | d, x)
        exp = dict(IX=q, D=r, N=q >> 15, Z=int(q == 0), V=0, C=int(2 * r >= x))
        yield f"E:D={e:04X}{d:04X} IX={x:04X}", pick(cpu, exp), exp


def edivs(cpu):
    for q, x in pairs(1000):
        q, x = signed(q), signed(x) or 3
        r = rng.randrange(abs(x))
        n = q * x + (r if q * x > 0 or q == 0 and rng.random() < .5 else -r)
        r = n - q * x
        if q == 0 and n == 0:
            r = 0
        cpu.reset(E=n >> 16 & 0xFFFF, D=n & 0xFFFF, IX=x & 0xFFFF)
        cpu.run("3729")
        exp = dict(IX=q & 0xFFFF, D=r & 0xFFFF, N=int(q < 0), Z=int(q == 0), V=0,
                   C=int(2 * abs(r) >= abs(x)))
        yield f"{n} / {x}", pick(cpu, exp), exp


def fdiv(cpu):
    for d, x in pairs(1000):
        ccr = rng.choice([0, 0xFF00])
        cpu.reset(D=d, IX=x, CCR=ccr)
        cpu.run("372B")
        exp = dict(V=int(x <= d), C=int(x == 0), N=int(ccr != 0))
        if d < x:
            q, r = divmod(d << 16, x)
            exp.update(IX=q, D=r, Z=int(q == 0))
        else:
            exp.update(IX=0xFFFF, Z=0)             # D is indeterminate
        yield f"D={d:04X} IX={x:04X}", pick(cpu, exp), exp


def carry_forms():
    """All 76 ADC/SBC encodings: (name, reg, width, subtract, mode, opcode)."""
    for sub, low in ((0, 3), (1, 2)):
        op = "SBC" if sub else "ADC"
        for reg, base in (("A", 0x40), ("B", 0xC0)):
            for i in range(3):
                b = base + 16 * i + low
                for mode, prefix in (("IND8", ""), ("IND16", "17"), ("E", "27")):
                    yield op + reg, reg, 1, sub, mode + "XYZ"[i], f"{prefix}{b:02X}"
            yield op + reg, reg, 1, sub, "IMM", f"{base + 48 + low:02X}"
            yield op + reg, reg, 1, sub, "EXT", f"17{base + 48 + low:02X}"
        for i in range(3):
            yield op + "D", "D", 2, sub, "IND8" + "XYZ"[i], f"{0x80 + 16 * i + low:02X}"
            yield op + "D", "D", 2, sub, "E" + "XYZ"[i], f"27{0x80 + 16 * i + low:02X}"
            yield op + "D", "D", 2, sub, "IND16" + "XYZ"[i], f"37{0xC0 + 16 * i + low:02X}"
            yield op + "E", "E", 2, sub, "IND16" + "XYZ"[i], f"37{0x40 + 16 * i + low:02X}"
        for reg, base in (("D", 0xB0), ("E", 0x30)):
            yield op + reg, reg, 2, sub, "IMM", f"37{base + low:02X}"
            yield op + reg, reg, 2, sub, "EXT", f"37{base + 0x40 + low:02X}"


def add_sub_carry(cpu, reg, width, sub, mode, opcode):
    bits = 8 * width
    mask, top = (1 << bits) - 1, 1 << (bits - 1)
    edge = [0, 1, 0xF, 0x10, top - 1, top, top + 1, mask - 1, mask]
    data = list(itertools.product(edge, edge)) + [
        (rng.getrandbits(bits), rng.getrandbits(bits)) for _ in range(120)]
    for (a, m), c in itertools.product(data, (0, 1)):
        regs = dict(CCR=c << 8, IX=0x2000, IY=0x2000, IZ=0x2000, E=0x10)
        cpu.reset(**{**regs, reg: a})
        if mode == "IMM":
            operand = f"{m:0{2 * width}X}"
        elif mode == "EXT":
            operand = "2010"
        else:
            operand = {"IND8": "10", "IND16": "0010", "E": ""}[mode[:-1]]
        cpu.poke(0x2010, m, width)
        cpu.run(opcode + operand)
        total = a - m - c if sub else a + m + c
        stotal = signed(a, bits) - signed(m, bits) - c if sub else signed(a, bits) + signed(m, bits) + c
        r = total & mask
        exp = {reg: r, "N": r >> (bits - 1), "Z": int(r == 0), "C": int(not 0 <= total <= mask),
               "V": int(not -top <= stotal < top)}
        if width == 1 and not sub:
            exp["H"] = int((a & 15) + (m & 15) + c > 15)
        yield f"{mode} {reg}={a:X} M={m:X} C={c}", pick(cpu, exp), exp


# name -> (kind, template, first opcode byte for X; Y and Z follow at +0x10)
ADDRESS_FORMS = {
    "LDAB IND8": (8, "{0:02X}{off}", 0xC5), "LDAB IND16": (16, "17{0:02X}{off}", 0xC5),
    "LDAB E": ("E", "27{0:02X}", 0xC5), "STD IND16": (16, "37{0:02X}{off}", 0xCA),
    "BCLR IND8": (8, "17{0:02X}01{off}", 0x08), "BCLR IND16": (16, "{0:02X}01{off}", 0x08),
    "BSET IND8": (8, "17{0:02X}01{off}", 0x09), "BSET IND16": (16, "{0:02X}01{off}", 0x09),
    "BCLRW IND16": (16, "27{0:02X}{off}0001", 0x08), "BSETW IND16": (16, "27{0:02X}{off}0001", 0x09),
    "BRCLR IND8": (8, "{0:02X}01{off}10", 0xCB), "BRCLR IND16": (16, "{0:02X}01{off}0010", 0x0A),
    "BRSET IND8": (8, "{0:02X}01{off}10", 0x8B), "BRSET IND16": (16, "{0:02X}01{off}0010", 0x0B),
}


def data_address(cpu, kind, template, base, i):
    """EA = (extension:index + offset) mod 1 MB; no register is modified.

    Exception: for X and Y, offsets 0 to 0xFFF do not wrap (see the .slaspec).
    """
    index, ext = "I" + "XYZ"[i], "XYZ"[i] + "K"
    cases = list(pairs(60))
    for n, (idx, off) in enumerate(cases):
        bank = 0 if i == 2 else n % 16             # Z uses ctxZK, 0 in this language
        if kind == 8:
            off &= 0xFF
        disp = off if kind == 8 else signed(off)
        cpu.reset(**{index: idx, ext: bank, "E": off})
        cpu.run(template.format(base + 16 * i, off=f"{off:0{kind // 4}X}" if kind != "E" else ""))
        ea = (bank << 16) + idx + disp
        if i == 2 or kind == "E" or not 0 <= disp <= 0xFFF:
            ea &= MB
        exp = dict(ea={ea}, idx=idx, ext=bank)
        yield (f"{bank:X}:{idx:04X}{disp:+X}",
               dict(ea=set(cpu.accesses), idx=cpu[index], ext=cpu[ext]), exp)


# Values for the stack tests. PSHM mask bit 0 is D; PULM mask bit 0 is the CCR.
STACKED = {"D": 0xD1D2, "E": 0xE1E2, "IX": 0x1112, "IY": 0x2122, "IZ": 0x3132, "K": 0xA5C3, "CCR": 0x5A46}
MAC = {"HR": 0x0102, "IR": 0x0304, "AM": 0x11121314, "AM_EXT": 0x0B, "XMSK": 0x21, "YMSK": 0x22}
STACKS = [0x3F00, 0x3F01, 0x10000, 0x20001]


def registers(values):
    """Split the K and CCR words into the module's registers."""
    out = dict(values)
    if "K" in out:
        k = out.pop("K")
        out |= {"EK": k >> 12, "XK": k >> 8 & 15, "YK": k >> 4 & 15, "ZK": k & 15}
    if "CCR" in out:
        out["PK"] = out["CCR"] & 15
    return out


def push_pull_bytes(cpu):
    """CPU16RM 6-171, 6-172, 6-175, 6-176: the byte is at SP+1, and SP moves by 1."""
    for sp, (reg, push, pull) in itertools.product(STACKS, (("A", "3708", "3709"), ("B", "3718", "3719"))):
        cpu.reset(SSP=sp, **{reg: 0x9C})
        cpu.run(push)
        yield f"PSH{reg} SP={sp:X}", dict(sp=cpu["SSP"], mem=cpu.mem), dict(sp=sp - 1, mem={sp + 1: 0x9C})
        cpu.reset(SSP=sp)
        cpu.poke(sp + 2, 0x9C, 1)
        cpu.run(pull)
        yield f"PUL{reg} SP={sp:X}", dict(sp=cpu["SSP"], reg=cpu[reg]), dict(sp=sp + 1, reg=0x9C)


def push_pull_many(cpu):
    """CPU16RM 6-173, 6-177: mask bit 0 first, each word at SP, then SP - 2. PULM undoes it."""
    for mask, sp in itertools.product(range(128), (0x3F00, 0x10000)):
        names = [n for b, n in enumerate(STACKED) if mask >> b & 1]
        cpu.reset(SSP=sp, **registers(STACKED))
        cpu.run(f"34{mask:02X}")
        want = {}
        for i, name in enumerate(names):
            want |= {sp - 2 * i: STACKED[name] >> 8, sp - 2 * i + 1: STACKED[name] & 0xFF}
        low = sp - 2 * len(names)
        yield f"PSHM {names} SP={sp:X}", dict(sp=cpu["SSP"], mem=cpu.mem), dict(sp=low, mem=want)
        cpu.reset(SSP=low)
        for i, name in enumerate(names):
            cpu.poke(sp - 2 * i, STACKED[name], 2)
        cpu.run(f"35{int(f'{mask:07b}'[::-1], 2):02X}")
        exp = registers({n: STACKED[n] for n in names})
        if "CCR" in names:                         # table 5-28: PULM restores CCR[15:4], not PK
            exp |= {"CCR": STACKED["CCR"] & 0xFFF0, "PK": 0}
        yield f"PULM {names} SP={low:X}", dict(sp=cpu["SSP"]) | {r: cpu[r] for r in exp}, dict(sp=sp) | exp


def push_pull_mac(cpu):
    """CPU16RM 6-178: HR is at the lowest address, the address masks at the highest."""
    sp = 0x3F00
    layout = [0x0102, 0x0304, 0x1314, 0x1112, 0x000B, 0x2122]
    cpu.reset(SSP=sp, **MAC)
    cpu.run("27B8")
    want = {sp - 10 + 2 * i + j: w >> 8 * (1 - j) & 0xFF for i, w in enumerate(layout) for j in (0, 1)}
    yield "PSHMAC", dict(sp=cpu["SSP"], mem=cpu.mem), dict(sp=sp - 12, mem=want)
    cpu.reset(SSP=sp - 12)
    for i, word in enumerate(layout):
        cpu.poke(sp - 10 + 2 * i, word, 2)
    cpu.run("27B9")
    yield "PULMAC", dict(sp=cpu["SSP"]) | {r: cpu[r] for r in MAC}, dict(sp=sp) | MAC


def stack_index(cpu):
    """CPU16RM 6-241, 6-245: TSX gives SP + 2 and TXS gives IX - 2, including the bank."""
    for n, (sp, low) in itertools.product(range(3), ((s, op) for s in STACKS + [0x1FFFE] for op in "ST")):
        index, ext = "I" + "XYZ"[n], "XYZ"[n] + "K"
        if low == "S":
            cpu.reset(SSP=sp)
            cpu.run(f"27{0x4F + 16 * n:02X}")
            got = cpu[ext] << 16 | cpu[index]
            yield f"TS{index[1]} SP={sp:X}", dict(index=got, sp=cpu["SSP"]), dict(index=sp + 2, sp=sp)
        else:
            at = sp + 2
            cpu.reset(**{ext: at >> 16, index: at & 0xFFFF})
            cpu.run(f"37{0x4E + 16 * n:02X}")
            yield f"T{index[1]}S {index}={at:X}", dict(sp=cpu["SSP"]), dict(sp=sp)


def jump_address(cpu, opcode, i):
    """EA = (0:index + signed offset20) mod 1 MB; the extension field is unused."""
    index, ext = "I" + "XYZ"[i], "XYZ"[i] + "K"
    offsets = [0, 2, 0x10000, 0x20000, 0x7FFFE, 0x80000, 0xF0000, 0xFFFFE]
    for off, idx, bank in itertools.product(offsets, EDGE + [0x9E9C], (0, 1, 15)):
        cpu.reset(**{index: idx, ext: bank})
        cpu.run(f"{opcode:02X}{off:06X}")
        yield (f"{ext}={bank:X} {index}={idx:04X} off={off:05X}",
               dict(target=cpu.target), dict(target=idx + off & MB))


def check_sla(built):
    """The committed .sla must be compiled from the committed .slaspec."""
    def body(path):
        data = path.read_bytes()
        return data[:4], zlib.decompress(data[4:])
    same = body(built) == body(LANG_DIR / "68HC16.sla")
    yield "committed 68HC16.sla", dict(up_to_date=same), dict(up_to_date=True)


def check_cspecs():
    """Stack settings the decompiler needs to follow values saved across calls."""
    for path in sorted(LANG_DIR.glob("*.cspec")):
        tree = ElementTree.parse(path)
        # See the comment at this entry in 68HC16_JTEC.cspec.
        stack_entry = tree.find("default_proto/prototype/input/pentry/addr[@space='stack']") is not None
        yield f"{path.name} default convention", dict(stack_entry=stack_entry), dict(stack_entry=True)
        for proto in tree.iter("prototype"):
            kept = {r.get("name") for r in proto.find("unaffected")}
            got = dict(extrapop=proto.get("extrapop"), stack_regs=kept & {"SSP", "SP", "SK"})
            yield f"{path.name} {proto.get('name')}", got, dict(extrapop="4", stack_regs={"SSP"})


def each(case, cpu, variants):
    for variant in variants:
        yield from case(cpu, *variant)


def main():
    work = Path(tempfile.mkdtemp(prefix="hc16_pcode_"))
    try:
        lang = work / "languages"
        shutil.copytree(LANG_DIR, lang)
        (lang / "68HC16.sla").unlink()
        sleigh = Path(pypcode.__file__).parent / "bin" / ("sleigh.exe" if sys.platform == "win32" else "sleigh")
        res = subprocess.run([str(sleigh), str(lang / "68HC16.slaspec"), str(lang / "68HC16.sla")],
                             capture_output=True, text=True)
        if res.returncode:
            print(res.stdout + res.stderr, file=sys.stderr)
            return 2
        cpu = Cpu(lang)
        tests = [("68HC16.sla freshness", check_sla(lang / "68HC16.sla")),
                 (".cspec stack settings", check_cspecs())]
        for name, *args in (("EMUL", "3725", False, 0), ("EMULS", "3726", True, 0), ("FMULS", "3727", True, 1)):
            tests.append((name, multiply(cpu, *args)))
            tests.append((name + "; ADCE #0", round_after_multiply(cpu, *args)))
        tests += [("EDIV", ediv(cpu)), ("EDIVS", edivs(cpu)), ("FDIV", fdiv(cpu))]
        tests += [("PSHA, PSHB, PULA, PULB", push_pull_bytes(cpu)), ("PSHM, PULM", push_pull_many(cpu)),
                  ("PSHMAC, PULMAC", push_pull_mac(cpu)), ("TSX, TXS and Y, Z forms", stack_index(cpu))]
        forms = list(carry_forms())
        assert len(forms) == 76
        for name in dict.fromkeys(f[0] for f in forms):
            tests.append((name + " (all modes)", each(
                add_sub_carry, cpu, [f[1:] for f in forms if f[0] == name])))
        for name, (kind, template, base) in ADDRESS_FORMS.items():
            tests.append((name + ",X/Y/Z address", each(
                data_address, cpu, [(kind, template, base, i) for i in range(3)])))
        for name, base in (("JMP", 0x4B), ("JSR", 0x89)):
            tests.append((name + " IND20 target", each(
                jump_address, cpu, [(base + 16 * i, i) for i in range(3)])))

        failed = 0
        for name, cases in tests:
            total, bad, first = 0, 0, None
            for desc, got, exp in cases:
                total += 1
                if got != exp:
                    bad += 1
                    first = first or f"{desc}: got {got}, expected {exp}"
            failed += bad > 0
            print(f"{'FAIL' if bad or not total else 'ok  '} {name:28} {total - bad}/{total}")
            if first:
                print(f"     first: {first}")
        print(f"\n{len(tests) - failed}/{len(tests)} groups passed")
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

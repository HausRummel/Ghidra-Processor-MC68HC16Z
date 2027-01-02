#!/usr/bin/env python3
"""
68HC16 reference test: auto-analysis must find the address that an indexed instruction
reads or writes when the code loads the bank and index register with constants.

Ghidra's constant analyzer gives up on some p-code that the decompiler and the emulator
handle, so the other tests can pass while these references are lost.

Uses the installed Ghidra module, like run_disasm_tests.py:

    GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_reference_tests.py

Exit codes: 0 = all pass (or skipped), 1 = mismatch, 2 = no Ghidra with --no-allow-skip.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from run_disasm_tests import SCRIPTS_DIR, find_headless

BASE, SLOT, SIZE = 0x10000, 0x40, 0x12000
LANGUAGES = ["cpu16", "default", "JTEC"]
# Bank and index register values. Index 0 matters: the analyzer can lose the address only there.
BASES = [(1, 0x8000), (2, 0x0000)]
X, Y, S = "379C 37BC", "379D 37BD", "379F 37BF"     # TBXK; LDX # / TBYK; LDY # / TBSK; LDS #
# (name, register to load, other setup, tested instruction, offset it must refer to)
CASES = [
    ("LDAA 9,X", X, "", "4509", 0x9),
    ("LDAA 9,Y", Y, "", "5509", 0x9),
    ("STD $10,X", X, "", "8A10", 0x10),
    ("STD $10,Y", Y, "", "9A10", 0x10),
    ("LDAA $123,X", X, "", "17450123", 0x123),
    ("LDAA $123,Y", Y, "", "17550123", 0x123),
    ("LDAA $1234,X", X, "", "17451234", 0x1234),
    ("LDAA $1234,Y", Y, "", "17551234", 0x1234),
    ("LDAA -$100,X", X, "", "1745FF00", -0x100),
    ("LDAA -$100,Y", Y, "", "1755FF00", -0x100),
    ("LDAA E,X", X, "37351234", "2745", 0x1234),      # LDE #$1234
    ("LDAA E,Y", Y, "37351234", "2755", 0x1234),
    ("BCLR 9,X", X, "", "17080109", 0x9),
    ("BCLR 9,Y", Y, "", "17180109", 0x9),
    ("BSET 9,X", X, "", "17090109", 0x9),
    ("BSET 9,Y", Y, "", "17190109", 0x9),
    ("BRCLR 9,X", X, "", "CB010900", 0x9),
    ("BRCLR 9,Y", Y, "", "DB010900", 0x9),
    ("BRSET 9,X", X, "", "8B010900", 0x9),
    ("BRSET 9,Y", Y, "", "9B010900", 0x9),
    ("BCLR $123,X", X, "", "08010123", 0x123),
    ("BCLR $123,Y", Y, "", "18010123", 0x123),
    ("BSET $123,X", X, "", "09010123", 0x123),
    ("BSET $123,Y", Y, "", "19010123", 0x123),
    ("BCLRW $124,X", X, "", "270801240001", 0x124),
    ("BSETW $124,Y", Y, "", "271901240001", 0x124),
    ("BRCLR $123,X", X, "", "0A0101230000", 0x123),
    ("BRSET $123,Y", Y, "", "1B0101230000", 0x123),
    ("TSX; LDD 4,X", S, "274F", "8504", 0x6),
    ("TSY; LDD 4,Y", S, "275F", "9504", 0x6),
]

RUNS = [(bank, index, *case) for bank, index in BASES for case in CASES]


def references(headless, language, work):
    blob = bytearray(bytes.fromhex("274C") * (SIZE // 2))       # NOP
    addresses = []
    for i, (bank, index, _, load, setup, code, _) in enumerate(RUNS):
        before = bytes.fromhex(f"F5{bank:02X} {load}{index:04X} {setup}")      # LDAB #bank; ...
        # NOPs after the instruction, so that either side of a branch is code
        data = before + bytes.fromhex(code) + bytes.fromhex("274C" * 4 + "27F7")
        blob[i * SLOT:i * SLOT + len(data)] = data
        addresses.append(BASE + i * SLOT + len(before))
    binary, out = work / f"{language}.bin", work / f"{language}.txt"
    binary.write_bytes(blob)
    project = work / f"project_{language}"
    project.mkdir()
    res = subprocess.run(
        [str(headless), str(project), "HC16Test", "-import", str(binary),
         "-processor", f"68HC16:BE:24:{language}", "-loader", "BinaryLoader",
         "-loader-baseAddr", hex(BASE), "-scriptPath", str(SCRIPTS_DIR),
         "-postScript", "DumpReferences.java", f"{BASE:x}", str(SLOT), str(len(RUNS)), str(out),
         "-noanalysis", "-deleteProject"], capture_output=True, text=True)
    if not out.exists():
        raise RuntimeError(f"DumpReferences produced no output\n{res.stdout[-3000:]}\n{res.stderr[-3000:]}")
    return addresses, [line.split() for line in out.read_text().split("\n")[:-1]]


def main():
    headless = find_headless()
    if headless is None:
        print("SKIP: GHIDRA_INSTALL_DIR is not set or has no analyzeHeadless")
        return 2 if "--no-allow-skip" in sys.argv else 0
    work, failed = Path(tempfile.mkdtemp(prefix="hc16_references_")), 0
    try:
        for language in LANGUAGES:
            addresses, results = references(headless, language, work)
            for (bank, index, name, _, _, _, offset), at, found in zip(RUNS, addresses, results, strict=True):
                target = f"{(bank << 16) + index + offset:06X}"
                here = [f.split(">")[1] for f in found if f.startswith(f"{at:06X}>")]
                if here != [target]:
                    failed += 1
                    print(f"FAIL {language:8} {name} from {bank:X}:{index:04X}: "
                          f"expected {target}, got {here or 'no reference'}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    total = len(RUNS) * len(LANGUAGES)
    print(f"{total - failed}/{total} cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

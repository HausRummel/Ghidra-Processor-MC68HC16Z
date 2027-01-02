#!/usr/bin/env python3
"""
68HC16 decompiler tests: registers saved on the stack across a subroutine call.

Guards the stack settings in the .cspec files (extrapop, <unaffected>), which
the disassembly and p-code tests cannot see. Uses the installed Ghidra module,
like run_disasm_tests.py:

    GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_decomp_tests.py

Exit codes: 0 = all pass (or skipped), 1 = mismatch, 2 = no Ghidra with --no-allow-skip.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from run_disasm_tests import SCRIPTS_DIR, find_headless

BASE, SLOT, CALLEE = 0x10000, 0x40, 0x11000
LANGUAGES = ["cpu16", "default", "JTEC"]
JSR = "FA011000"
PERIPHERAL = "LDAA; STAA; PSHM K; PULM K; LDAA; STAA"

# (description, code, regex the decompiled C must match). "LBSR" is assembled per slot.
# Ghidra's label prefixes vary (DAT_, _UNK_, ...), so only the address is matched.
SAVED_D = r"004000 = param_1;"
CASES = [
    ("PSHM D; PULM D, no call", "3401 37B51111 3540 37FA4000 27F7", SAVED_D),
    ("PSHM D; JSR; PULM D", f"3401 {JSR} 3540 37FA4000 27F7", r"leaf\(\); \w+" + SAVED_D),
    ("PSHM D; LBSR; PULM D", "3401 LBSR 3540 37FA4000 27F7", r"leaf\(\); \w+" + SAVED_D),
    ("PSHM IX; JSR; PULM IX", f"3404 {JSR} 3510 17BC4000 27F7", r"leaf\(\); \w+004000 = unaff_IX;"),
    ("PSHM D; JSR; JSR; PULM D", f"3401 {JSR} {JSR} 3540 37FA4000 27F7", SAVED_D),
    ("PSHM D; AIS -4; JSR; AIS 4; PULM D", f"3401 3FFC {JSR} 3F04 3540 37FA4000 27F7", SAVED_D),
    ("PSHA; JSR; PULA", f"17750300 3708 {JSR} 3709 177A4001 27F7",
     r"(\w+) = \w+000300; leaf\(\); \w+004001 = \1;"),
    ("PSHM D; CLRE; PSHM E; JSR; PULM E; PULM D",
     f"3401 2775 3402 {JSR} 3520 3540 377A4002 37FA4000 27F7", r"004002 = 0; \w+" + SAVED_D),
    # These two need a stack <pentry> in the default convention. Without one, A becomes 0.
    ("loop: PSHA; JSR; PULA; DECA; BNE", f"17754000 3708 {JSR} 3709 3701 B6F0 37F54002 37FA4010 27F7",
     r"do \{ leaf\(\); (\w+) = \1 \+ -1; \} while \(\1 != '.0'\); \w+004010 = \w+004002;"),
    ("JSR; LDAB #0; JSR, A passed on", f"{JSR} F500 {JSR} 37FA4010 27F7",
     r"leaf\(\); \w+004010 = leaf\(\(uint\)extraout_A << 8\);"),
    # Only YK is used after the loop. ZK must not leak into it from the same saved word.
    ("loop: PSHM K; JSR; PULM K; INC; BNE; LDD 0,Y", f"3420 {JSR} 3502 17334020 B6EE 9500 37FA4010 27F7",
     r"^(?!.*ZK).*unaff_YK.*do \{.*leaf\(\);.*\} while \("),
    # LDAB #4; TBXK; LDX #0, then twice LDAA $2A,X; STAA $4020, with PSHM K; PULM K between.
    # The second read's address is only known once the bank register is followed through the stack.
    (PERIPHERAL, f"F504 379C 37BC0000 452A 177A4020 3420 3502 452A 177A4020 {JSR} 27F7",
     r"\w+004020 = \w+04002a; leaf\(\);"),
]
# In the JTEC language that address is a volatile peripheral, so both reads must show.
JTEC_ONLY = {PERIPHERAL: r"04002a;.*04002a;.*leaf\(\);"}
# Signs that the decompiler lost the stack pointer, or discarded RAM values too early.
LOST = ["in_SSP", "auStack", "uStackY", "ERROR", "Heritage AFTER dead removal"]


def decompile(headless, language, work):
    blob = bytearray(CALLEE - BASE + 4)
    for i, (_, code, _) in enumerate(CASES):
        if "LBSR" in code:                                 # offset is from its own address + 6
            at = BASE + i * SLOT + len(bytes.fromhex(code.split("LBSR")[0]))
            code = code.replace("LBSR", f"27F9{CALLEE - at - 6 & 0xFFFF:04X}")
        data = bytes.fromhex(code)
        blob[i * SLOT:i * SLOT + len(data)] = data
    blob[CALLEE - BASE:] = bytes.fromhex("274C27F7")       # NOP; RTS
    binary, out = work / f"{language}.bin", work / f"{language}.txt"
    binary.write_bytes(blob)
    project = work / f"project_{language}"
    project.mkdir()
    res = subprocess.run(
        [str(headless), str(project), "HC16Test", "-import", str(binary),
         "-processor", f"68HC16:BE:24:{language}", "-loader", "BinaryLoader",
         "-loader-baseAddr", hex(BASE), "-scriptPath", str(SCRIPTS_DIR),
         "-postScript", "DumpDecomp.java", f"{BASE:x}", str(SLOT), str(len(CASES)), f"{CALLEE:x}", str(out),
         "-noanalysis", "-deleteProject"], capture_output=True, text=True)
    if not out.exists():
        raise RuntimeError(f"DumpDecomp produced no output\n{res.stdout[-3000:]}\n{res.stderr[-3000:]}")
    return [line.split("|", 1)[1] for line in out.read_text().splitlines()]


def main():
    headless = find_headless()
    if headless is None:
        print("SKIP: GHIDRA_INSTALL_DIR is not set or has no analyzeHeadless")
        return 2 if "--no-allow-skip" in sys.argv else 0
    work, failed = Path(tempfile.mkdtemp(prefix="hc16_decomp_")), 0
    try:
        for language in LANGUAGES:
            for (name, _, expected), text in zip(CASES, decompile(headless, language, work), strict=True):
                wanted = [expected] + ([JTEC_ONLY[name]] if language == "JTEC" and name in JTEC_ONLY else [])
                bad = [f"no match for {w!r}" for w in wanted if not re.search(w, text)]
                bad += [f"found {w!r}" for w in LOST if w in text]
                failed += bool(bad)
                print(f"{'FAIL' if bad else 'ok  '} {language:8} {name}")
                if bad:
                    print(f"     {'; '.join(bad)}\n     {text}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    total = len(CASES) * len(LANGUAGES)
    print(f"\n{total - failed}/{total} cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

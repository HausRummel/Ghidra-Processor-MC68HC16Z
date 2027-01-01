#!/usr/bin/env python3
"""
68HC16 script test: ApplyRegisterBitEquates.java names firmware-specific values
only in programs that use that firmware's preset language.

Uses the installed Ghidra module, like run_disasm_tests.py:

    GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_equate_tests.py

Exit codes: 0 = all pass (or skipped), 1 = mismatch, 2 = no Ghidra with --no-allow-skip.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from run_disasm_tests import SCRIPTS_DIR, find_headless

MODULE_SCRIPTS = SCRIPTS_DIR.parents[1] / "MC68HC16Z3" / "data" / "GhidraScripts"
BASE, SLOT = 0x10000, 0x40          # slots are wider than the script's search window
LANGUAGES = ["cpu16", "default", "JTEC"]
# (register, load immediate; store; RTS, equate name, preset language or None for all)
CASES = [
    (0x0FFA00, "37B58000 37FA4000 27F7", "SIMCR_EXOFF", None),
    (0x0FFA27, "7555 177A4000 27F7", "SWSR_SERVICE_1", None),
    (0x0FFA27, "75AA 177A4000 27F7", "SWSR_SERVICE_2", None),
    (0x0FFA00, "37B581CF 37FA4000 27F7", "SIMCR_JTEC_INIT", "JTEC"),
    (0x0FFA21, "75B4 177A4000 27F7", "SYPCR_JTEC_INIT", "JTEC"),
    (0x0FFC08, "37B50058 37FA4000 27F7", "SCCR0_JTEC_BAUD", "JTEC"),
]


def equates(headless, language, work):
    blob = bytearray(bytes.fromhex("274C") * (len(CASES) * SLOT // 2))       # NOPs
    for i, (_, code, _, _) in enumerate(CASES):
        data = bytes.fromhex(code)
        blob[i * SLOT:i * SLOT + len(data)] = data
    binary, out = work / f"{language}.bin", work / f"{language}.txt"
    binary.write_bytes(blob)
    project = work / f"project_{language}"
    project.mkdir()
    res = subprocess.run(
        [str(headless), str(project), "HC16Test", "-import", str(binary),
         "-processor", f"68HC16:BE:24:{language}", "-loader", "BinaryLoader",
         "-loader-baseAddr", hex(BASE), "-scriptPath", f"{SCRIPTS_DIR};{MODULE_SCRIPTS}",
         "-postScript", "DumpEquates.java", f"{BASE:x}", str(SLOT), str(out),
         *(f"{reg:x}" for reg, _, _, _ in CASES),
         "-noanalysis", "-deleteProject"], capture_output=True, text=True)
    if not out.exists():
        raise RuntimeError(f"DumpEquates produced no output\n{res.stdout[-3000:]}\n{res.stderr[-3000:]}")
    return set(out.read_text().split())


def main():
    headless = find_headless()
    if headless is None:
        print("SKIP: GHIDRA_INSTALL_DIR is not set or has no analyzeHeadless")
        return 2 if "--no-allow-skip" in sys.argv else 0
    work, failed = Path(tempfile.mkdtemp(prefix="hc16_equates_")), 0
    try:
        for language in LANGUAGES:
            found = equates(headless, language, work)
            expected = {name for _, _, name, only in CASES if only in (None, language)}
            failed += found != expected
            print(f"{'ok  ' if found == expected else 'FAIL'} {language:8} {len(found)} names")
            if found != expected:
                print(f"     missing {sorted(expected - found)}, unexpected {sorted(found - expected)}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{len(LANGUAGES) - failed}/{len(LANGUAGES)} languages passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

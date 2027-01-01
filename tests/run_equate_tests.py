#!/usr/bin/env python3
"""
68HC16 script test: the register names ApplyRegisterBitEquates.java applies, what a
rerun does to wrong names from older versions, and that firmware-specific names
appear only in that firmware's preset language.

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
# (register, immediate, its size in bytes, expected name or None, what an older script version left)
# Values are from MC68HC16ZUM Appendix D. *_JTEC_* names are expected only in the JTEC language.
CASES = [
    (0x0FFA00, 0x8000, 2, "SIMCR_EXOFF", ""),
    (0x0FFA27, 0x55, 1, "SWSR_SERVICE_1", ""),
    (0x0FFA27, 0xAA, 1, "SWSR_SERVICE_2", ""),
    (0x0FFA00, 0x81CF, 2, "SIMCR_JTEC_INIT", ""),
    (0x0FFA21, 0xB4, 1, "SYPCR_JTEC_INIT", ""),
    (0x0FFC08, 0x0058, 2, "SCCR0_JTEC_BAUD", ""),
    # Operand size decides between the high byte and the whole register.
    (0x0FFA00, 0x80, 1, "SIMCR_EXOFF_H", ""),
    (0x0FFA00, 0x0080, 2, "SIMCR_SUPV", "SIMCR_EXOFF_H=80"),
    # Registers whose bits were wrong, with and without the old name already applied.
    (0x0FF70A, 0x0080, 2, "ADCTL0_RES10", ""),
    (0x0FF70A, 0x0010, 2, None, "ADCTL0_RES10=10"),
    (0x0FF70A, 0x1F, 1, None, "ADCTL0_PRS_MASK_H=1F"),
    (0x0FF70C, 0x0040, 2, "ADCTL1_SCAN", "ADCTL1_MULT=40"),
    (0x0FF70E, 0x8000, 2, "ADCSTAT_SCF", "ADCSTAT_CCF=8000"),
    (0x0FF904, 0x0700, 2, "ICR_IPL_MASK", "ICR_ICF_MASK=700"),
    (0x0FF90C, 0x40, 1, "PACTL_PAEN", "PACTL_PAIS=40"),
    (0x0FF91E, 0xC0, 1, "TCTL1_OM5_OL5_MASK", "TCTL1_OM2_OL2_MASK=C0"),
    (0x0FF91F, 0xC0, 1, "TCTL2_EDG4_MASK", "TCTL2_EDG1_MASK=C0"),
    (0x0FF920, 0x08, 1, "TMSK1_OC1I", "TMSK1_I4O5I=8"),
    (0x0FF921, 0x07, 1, "TMSK2_CPR_MASK", ""),
    (0x0FF922, 0x80, 1, "TFLG1_I4O5F", "TFLG1_OC1F=80"),
    (0x0FF925, 0x80, 1, "PWMC_PPROUT", ""),
    (0x0FFC04, 0x38, 1, "QILR_ILQSPI_MASK", ""),
    (0x0FFD41, 0x80, 1, "QSPI_CMD_CONT", ""),
    (0x0FFA4C, 0x0007, 2, "CSBAR_BLKSZ_MASK", ""),
    (0x0FFA4E, 0x000E, 2, "CSOR_IPL_MASK", ""),
    (0x0FFB00, 0x0800, 2, "RAMMCR_RLCK", ""),
    (0x0FF820, 0x1000, 2, "MRMCR_BOOT", ""),
    # Names the script does not own stay.
    (0x0FFA00, 0x1234, 2, "MY_NAME", "MY_NAME=1234"),
]


def equates(headless, language, work):
    blob = bytearray(bytes.fromhex("274C") * (len(CASES) * SLOT // 2))  # NOPs, so slots run together
    for i, (_, value, size, _, _) in enumerate(CASES):
        # LDD #value; STD $4000, or LDAA #value; STAA $4000, then NOPs
        code = f"37B5{value:04X} 37FA4000" if size == 2 else f"75{value:02X} 177A4000"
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
         *(f"{reg:x}" + (f",{old}" if old else "") for reg, _, _, _, old in CASES),
         "-noanalysis", "-deleteProject"], capture_output=True, text=True)
    if not out.exists():
        raise RuntimeError(f"DumpEquates produced no output\n{res.stdout[-3000:]}\n{res.stderr[-3000:]}")
    return out.read_text().split("\n")[:-1]


def main():
    headless = find_headless()
    if headless is None:
        print("SKIP: GHIDRA_INSTALL_DIR is not set or has no analyzeHeadless")
        return 2 if "--no-allow-skip" in sys.argv else 0
    work, failed = Path(tempfile.mkdtemp(prefix="hc16_equates_")), 0
    try:
        for language in LANGUAGES:
            for (reg, value, _, name, _), found in zip(CASES, equates(headless, language, work), strict=True):
                expected = "" if name is None or ("_JTEC_" in name and language != "JTEC") else name
                failed += found != expected
                if found != expected:
                    print(f"FAIL {language:8} {reg:06X} {value:#x}: expected {expected!r}, got {found!r}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    total = len(CASES) * len(LANGUAGES)
    print(f"{total - failed}/{total} cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

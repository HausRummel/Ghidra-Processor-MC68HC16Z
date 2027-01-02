# 68HC16 disassembly regression tests

A lightweight harness that checks known instruction byte sequences disassemble to the expected
text through the **installed** Ghidra 68HC16 language. It guards against future `.slaspec` edits
silently breaking instruction decoding.

It does **not** test p-code semantics, only disassembly text. For that, see the next section.

## P-code semantics tests

`run_pcode_tests.py` executes the p-code of individual instructions and compares registers, flags
and effective addresses with models written from the CPU16 Reference Manual. It needs no Ghidra
install ([pypcode](https://pypi.org/project/pypcode/) bundles Ghidra's SLEIGH compiler), but does need a
recent Python (tested on 3.13; the pinned pypcode is not published for 3.11):

```sh
pip install -r tests/requirements-pcode.txt
python3 tests/run_pcode_tests.py
```

Covered: multiply/divide results and flags, all ADC/SBC forms, indexed effective addresses across
bank boundaries, indexed JMP/JSR targets, push/pull sizes, order and stack contents, TSX/TXS and
their Y and Z forms, and that the committed `68HC16.sla` is up to date with the `.slaspec`. **Not**
covered: MAC arithmetic, call/return behavior, division overflow and divide-by-zero traps, or
anything checked against real silicon.

## Decompiler tests

`run_decomp_tests.py` checks that the decompiler can follow registers across a subroutine call,
mostly ones saved on the stack, in all three language variants. It guards the stack settings in the `.cspec` files
and needs an installed module, set up as described below:

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_decomp_tests.py
```

## Register name tests

`run_equate_tests.py` runs `ApplyRegisterBitEquates.java` in all three languages. It checks register
names against values from the MC68HC16ZUM manual, that a rerun removes wrong names left by older
versions, and that names for one firmware's register values appear only in that firmware's language:

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_equate_tests.py
```

## Reference tests

`run_reference_tests.py` runs auto-analysis on code that loads a bank and index register with
constants, then checks that each `,X` and `,Y` instruction refers to the right address. The other
tests can pass while these references are lost:

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_reference_tests.py
```

## Disassembly harness

### Requirements

- Python 3 (standard library only).
- A Ghidra install with **this module installed** (drop `MC68HC16Z3/` into
  `<GhidraInstallDir>/Ghidra/Processors/`), so language id `68HC16:BE:24:default` resolves.
- `GHIDRA_INSTALL_DIR` pointing at that install.

### Running

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra_xx.y_PUBLIC
python3 tests/run_disasm_tests.py            # run all corpus files
python3 tests/run_disasm_tests.py tests/corpus/30_branches.disasm   # a subset
```

Exit codes: `0` = all pass (or skipped when no Ghidra), `1` = mismatch, `2` = harness/error or
`--no-allow-skip` with no Ghidra. Without `GHIDRA_INSTALL_DIR` the harness prints `SKIP` and exits
`0`, so a CI box without Ghidra stays green; pass `--no-allow-skip` to make "no Ghidra" a failure.

## Corpus format

`tests/corpus/*.disasm`, one vector per line:

```
HEXBYTES | EXPECTED_DISASM | comment
```

- `HEXBYTES` — the instruction bytes (spaces optional).
- `EXPECTED_DISASM` — the ratified disassembly text (whitespace is normalized before comparison).
- `comment` — provenance/notes, ignored by the runner.
- `@base 0xADDR` sets the load/disassemble address for following vectors (default `0x010000`).
  The base matters: branch targets render as absolute addresses (`inst_start + 6 + offset`, the
  CPU16 3-word pipeline), so a vector's expected text depends on where it sits.

Vectors are laid out one-per-slot on a fixed 10-byte stride, so a decode bug in one vector can't
desync the next.

## Adding vectors and the trust model

The owner's standalone **HC16 assembler is the encoding ground truth**; Ghidra is the **decoder
under test**. Do not blindly trust Ghidra's output as "golden" — that would happily bless a decoder
bug forever. Workflow:

1. Add lines with the trusted **bytes** (from the assembler, or the manual) and `?` for the
   expected text. Put the source/manual reference in the comment column.
2. Seed candidate text:
   ```sh
   python3 tests/run_disasm_tests.py --update      # fills '?' from Ghidra — candidates only
   ```
3. **Review** each candidate against the assembler source intent and the CPU16 manual
   (`MC68HC16Z3/data/Manual/`). Accept only when they agree (allowing deliberate display choices
   like the `bank:addr,X` form for IND20). A disagreement is a decoder bug found *before* commit.
4. Commit the corpus with the ratified expected values. From then on, a plain run is a pure
   regression gate. **Never run `--update` in CI.**

## Notes / caveats

- **Radix.** The `.slaspec` doesn't pin an immediate display radix; the installed Ghidra renders hex
  here (e.g. `LDAA #0x10`). The runner normalizes whitespace but compares the rendered text as-is,
  so a future change to the display radix would (correctly) require re-ratifying the goldens.
- **Context dependence.** The harness runs the `68HC16:BE:24:default` (generic) language, whose
  bank context defaults are `ctxEK=0`, `ctxZK=0`. Those defaults set the *bank* of the effective
  address in the p-code for `,Z` and `EXT16` operands, but the disassembly **text** the harness
  compares shows only the offset (e.g. `LDAA 0x2,Z`), so it is unaffected by the bank value. The
  JTEC preset (`68HC16:BE:24:JTEC`) uses `ctxZK=15` instead; it decodes to the same text.
- `tests/generated/` is scratch (blobs, headless projects) and is git-ignored.

## Program tests

`run_program_tests.py` checks what the *decompiler* makes of small whole routines
([`programs/routines.asm`](programs/routines.asm)): saved registers, byte and word pushes,
`TSX`/`TSY`/`TSZ`, stack arguments, `FMULS` rounding, multiply/divide and 64 KB bank crossing. It runs
the decompiler's final p-code (what the C text is printed from) on concrete inputs and compares memory
with the result the CPU16 manual gives, so it does not depend on variable names or C formatting. A
value the decompiler lost track of counts as unknown and never matches.

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_program_tests.py              # all routines
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 tests/run_program_tests.py -v TSX_READ  # one, with its C text
```

It needs an installed module, set up as described above, and runs the `default` and `JTEC` languages.
Each runs twice: `open`, where called subroutines have no saved signature (Ghidra's usual state), and
`saved`, where their recovered parameters are committed. Some errors only show in one of the two.

- **Expected results come from the CPU16 manual, never from Ghidra's output.**
- `KNOWN` and `KNOWN_IN_MODE` in the script list the routines that are wrong today, with the reason. They are reported
  without failing the run; one that starts passing does fail it, until it is taken off the list.
- After changing `routines.asm`, rebuild `routines.s19` with the
  [M68HC16_Assembler](https://github.com/HausRummel/M68HC16_Assembler):
  `python3 tests/run_program_tests.py --assemble /path/to/m68hc16-asm`.
- **Not** covered: MAC instructions, interrupts, `EDIVS` rounding of negative values (the manual does
  not define it), or anything checked against real silicon.

// DumpReferences.java
// Headless helper for tests/run_reference_tests.py.
//
// Makes a function at the start of each slot of the imported blob, runs auto-analysis,
// and writes one line per slot with the data references from its instructions:
//   INSTRUCTION_ADDRESS>TARGET_ADDRESS ...
//
// Script args: <baseHex> <stride> <count> <outFile>
//
// @category Test
// @keybinding
// @menupath
// @toolbar

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public class DumpReferences extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long base = Long.parseLong(args[0], 16);
        int stride = Integer.parseInt(args[1]);
        int count = Integer.parseInt(args[2]);

        for (int i = 0; i < count; i++) {
            Address at = toAddr(base + (long) i * stride);
            disassemble(at);
            createFunction(at, "CASE_" + i);
        }
        analyzeAll(currentProgram);

        List<String> lines = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            Address at = toAddr(base + (long) i * stride);
            List<String> found = new ArrayList<>();
            for (Instruction insn : currentProgram.getListing().getInstructions(
                    new AddressSet(at, at.add(stride - 1)), true)) {
                for (Reference ref : insn.getReferencesFrom()) {
                    if (ref.getReferenceType().isData() && ref.isMemoryReference()) {
                        found.add(String.format("%06X>%06X",
                            insn.getAddress().getOffset(), ref.getToAddress().getOffset()));
                    }
                }
            }
            lines.add(String.join(" ", found));
        }
        Files.write(Paths.get(args[3]), lines);
    }
}

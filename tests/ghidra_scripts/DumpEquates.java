// Writes one code snippet per register, adds the register reference, runs
// ApplyRegisterBitEquates.java and writes the resulting equate names, one per line.
// Args: <base hex> <slot size> <output file> <register hex>...
// @category Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class DumpEquates extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Address base = toAddr(Long.parseLong(args[0], 16));
        int slot = Integer.parseInt(args[1]);
        for (int i = 3; i < args.length; i++) {
            Address start = base.add((long) (i - 3) * slot);
            disassemble(start);
            Instruction load = getInstructionAt(start);
            Instruction store = load == null ? null : load.getNext();
            if (store == null) {
                throw new IllegalStateException("no code at " + start);
            }
            currentProgram.getReferenceManager().addMemoryReference(store.getAddress(),
                toAddr(Long.parseLong(args[i], 16)), RefType.WRITE, SourceType.USER_DEFINED, 0);
        }
        runScript("ApplyRegisterBitEquates.java");
        Set<String> names = new TreeSet<>();
        currentProgram.getEquateTable().getEquates().forEachRemaining((Equate e) -> names.add(e.getName()));
        Files.write(Path.of(args[2]), names);
    }
}

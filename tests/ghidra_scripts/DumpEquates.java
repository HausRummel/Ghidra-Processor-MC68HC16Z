// Each fixed-size slot holds an immediate load and a store. Adds the register reference to
// the store, adds equates left by an earlier script version, runs ApplyRegisterBitEquates.java
// twice, then writes the equate names on each load, one line per slot.
// Args: <base hex> <slot size> <output file> then per slot <register hex>[,<old name>=<value hex>]...
// @category Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class DumpEquates extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Address base = toAddr(Long.parseLong(args[0], 16));
        int slot = Integer.parseInt(args[1]);
        EquateTable table = currentProgram.getEquateTable();
        for (int i = 3; i < args.length; i++) {
            Address start = base.add((long) (i - 3) * slot);
            disassemble(start);
            Instruction load = getInstructionAt(start);
            Instruction store = load == null ? null : load.getNext();
            if (store == null) {
                throw new IllegalStateException("no code at " + start);
            }
            String[] parts = args[i].split(",");
            currentProgram.getReferenceManager().addMemoryReference(store.getAddress(),
                toAddr(Long.parseLong(parts[0], 16)), RefType.WRITE, SourceType.USER_DEFINED, 0);
            for (int k = 1; k < parts.length; k++) {
                String[] old = parts[k].split("=");
                Equate equate = table.getEquate(old[0]);
                if (equate == null) {
                    equate = table.createEquate(old[0], Long.parseLong(old[1], 16));
                }
                equate.addReference(start, 0);
            }
        }
        runScript("ApplyRegisterBitEquates.java");
        runScript("ApplyRegisterBitEquates.java");
        List<String> lines = new ArrayList<>();
        for (int i = 3; i < args.length; i++) {
            TreeSet<String> names = new TreeSet<>();
            for (Equate equate : table.getEquates(base.add((long) (i - 3) * slot), 0)) {
                names.add(equate.getName());
            }
            lines.add(String.join(",", names));
        }
        Files.write(Path.of(args[2]), lines);
    }
}

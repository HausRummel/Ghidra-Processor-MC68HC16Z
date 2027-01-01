// Decompiles the function in each fixed-size slot and writes "@INDEX|C code" (one line each).
// Args: <base hex> <slot size> <slot count> <callee hex> <output file>
// @category Tests
import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class DumpDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long base = Long.parseLong(args[0], 16);
        int slot = Integer.parseInt(args[1]);
        int count = Integer.parseInt(args[2]);
        createMemoryBlock("data", toAddr(0x4000L), null, 0x100, false);
        Address callee = toAddr(Long.parseLong(args[3], 16));
        disassemble(callee);
        createFunction(callee, "leaf");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < count; i++) {
            Address entry = toAddr(base + (long) i * slot);
            disassemble(entry);
            DecompileResults res = decompiler.decompileFunction(createFunction(entry, "test" + i), 60, monitor);
            String c = res.getDecompiledFunction() == null ? "ERROR " + res.getErrorMessage()
                    : res.getDecompiledFunction().getC();
            out.append("@" + i + "|" + c.replaceAll("\\s+", " ") + "\n");
        }
        decompiler.dispose();
        Files.writeString(Path.of(args[4]), out.toString());
    }
}

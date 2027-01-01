// Decompiles functions and writes the decompiler's final p-code and C text.
// Driven by tests/run_program_tests.py through analyzeHeadless -postScript.
//
// Args: <output file> <name:entry:kind:EK:ZK> ...   (hex numbers)
// Functions of kind "sub" come first. Everything is decompiled twice: in mode "open" no
// function has a saved signature; in mode "saved" the recovered parameters and return value
// of the "sub" functions are committed, as the "Decompiler Parameter ID" analyzer does.
// @category Tests
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;

public class DumpHighPcode extends GhidraScript {
    private final StringBuilder out = new StringBuilder();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        createMemoryBlock("data", toAddr(0x4000L), null, 0x200, false);
        createMemoryBlock("bank1", toAddr(0x10000L), null, 0x100, false);
        createMemoryBlock("bank2end", toAddr(0x2ff00L), null, 0x100, false);
        createMemoryBlock("bank3", toAddr(0x30000L), null, 0x100, false);
        for (int i = 1; i < args.length; i++) {
            String[] f = args[i].split(":");
            Address entry = toAddr(Long.parseLong(f[1], 16));
            setContext("ctxEK", entry, f[3]);
            setContext("ctxZK", entry, f[4]);
        }
        for (int i = 1; i < args.length; i++) {
            String[] f = args[i].split(":");
            Address entry = toAddr(Long.parseLong(f[1], 16));
            disassemble(entry);
            Function function = getFunctionAt(entry);
            if (function == null) {
                createFunction(entry, f[0]);
            }
            else {
                function.setName(f[0], SourceType.USER_DEFINED);
            }
        }
        for (String name : new String[] { "SSP", "EK", "XK", "YK", "ZK" }) {
            line("register", name, "" + currentProgram.getRegister(name).getOffset());
        }
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        line("mode", "open");
        for (int i = 1; i < args.length; i++) {
            decompile(decompiler, args[i].split(":"), false);
        }
        line("mode", "saved");
        for (int i = 1; i < args.length; i++) {
            decompile(decompiler, args[i].split(":"), true);
        }
        decompiler.dispose();
        Files.writeString(Path.of(args[0]), out.toString());
    }

    private void decompile(DecompInterface decompiler, String[] f, boolean save) throws Exception {
        Function function = getFunctionAt(toAddr(Long.parseLong(f[1], 16)));
        DecompileResults res = decompiler.decompileFunction(function, 60, monitor);
        HighFunction high = res.getHighFunction();
        if (save && high != null && f[2].equals("sub")) {
            HighFunctionDBUtil.commitParamsToDatabase(high, true,
                HighFunctionDBUtil.ReturnCommitOption.COMMIT, SourceType.ANALYSIS);
            res = decompiler.decompileFunction(function, 60, monitor);
            high = res.getHighFunction();
        }
        line("function", f[0], f[1]);
        if (high == null || res.getDecompiledFunction() == null) {
            line("error", res.getErrorMessage().replaceAll("\\s+", " "));
            return;
        }
        line("c", res.getDecompiledFunction().getC().replaceAll("\\s+", " "));
        dump(high);
    }

    private void setContext(String name, Address entry, String value) throws Exception {
        currentProgram.getProgramContext().setValue(currentProgram.getRegister(name), entry,
            entry.add(0x3f), new BigInteger(value, 16));
    }

    private void dump(HighFunction high) {
        LocalSymbolMap symbols = high.getLocalSymbolMap();
        for (int i = 0; i < symbols.getNumParams(); i++) {
            StringBuilder s = new StringBuilder();
            for (Varnode v : symbols.getParamSymbol(i).getStorage().getVarnodes()) {
                s.append(s.length() == 0 ? "" : " ").append(place(v));
            }
            line("param", s.toString());
        }
        for (PcodeBlockBasic block : high.getBasicBlocks()) {
            StringBuilder outs = new StringBuilder();
            for (int i = 0; i < block.getOutSize(); i++) {
                outs.append(i == 0 ? "" : " ").append(block.getOut(i).getIndex());
            }
            StringBuilder ins = new StringBuilder();
            for (int i = 0; i < block.getInSize(); i++) {
                ins.append(i == 0 ? "" : " ").append(block.getIn(i).getIndex());
            }
            line("block", "" + block.getIndex(), outs.toString(), ins.toString());
            for (Iterator<PcodeOp> it = block.getIterator(); it.hasNext();) {
                PcodeOp op = it.next();
                StringBuilder s = new StringBuilder();
                for (Varnode v : op.getInputs()) {
                    s.append(s.length() == 0 ? "" : " ").append(varnode(v));
                }
                String name = op.getMnemonic();
                if (op.getOpcode() == PcodeOp.INDIRECT && !op.getInput(0).isConstant() &&
                    !op.getOutput().isAddress() && op.getInput(0).getHigh() == op.getOutput().getHigh()) {
                    name = "INDIRECT_SAME";    // the C text keeps using the same variable
                }
                line("op", name, op.getOutput() == null ? "" : varnode(op.getOutput()),
                    s.toString());
            }
        }
    }

    private static String place(Varnode v) {
        return v.getAddress().getAddressSpace().getName() + "," + v.getOffset() + "," + v.getSize();
    }

    /** space,offset,size,id where id is "-" for constants and "i<n>" for function inputs. */
    private static String varnode(Varnode v) {
        String id = v.isConstant() || !(v instanceof VarnodeAST) ? "-"
                : (v.isInput() ? "i" : "") + ((VarnodeAST) v).getUniqueId();
        return place(v) + "," + id;
    }

    private void line(String... fields) {
        out.append(String.join("|", fields)).append('\n');
    }
}

package dev.nativeobfuscator.translate;

import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

/** Checks the field writes and entry rules before the normal native compiler checks the body. */
public final class NativeInitializer {
    public static final String NAME = "<clinit>";
    public static final String HELPER = "$$native$initialize";
    public static final String DESCRIPTOR = "()V";

    private NativeInitializer() {}

    public static void check(ClassNode owner, MethodNode method) throws MethodCompiler.Unsupported {
        if (!method.desc.equals(DESCRIPTOR) || method.access != ACC_STATIC
            || method.instructions.size() > 256)
            throw unsupported("requires a small static initializer");
        if (owner.methods.stream().anyMatch(m -> m.name.equals(HELPER) && m.desc.equals(DESCRIPTOR)))
            throw unsupported("reserved initializer helper already exists");

        var instructions = method.instructions;
        var terminal = instructions.getLast();
        while (terminal != null && terminal.getOpcode() < 0) terminal = terminal.getPrevious();
        if (terminal == null || terminal.getOpcode() != RETURN)
            throw unsupported("requires a field store followed by return");

        boolean stored = false;
        for (var instruction : instructions) {
            int opcode = instruction.getOpcode();
            if (opcode < 0) continue;
            if ((opcode == GETSTATIC || opcode == PUTSTATIC) && instruction instanceof FieldInsnNode access) {
                var field = JvmBridges.declaredField(owner, access);
                if (field == null || (field.access & (ACC_PRIVATE | ACC_STATIC | ACC_FINAL | ACC_VOLATILE))
                        != (ACC_PRIVATE | ACC_STATIC))
                    throw unsupported("only own private mutable nonvolatile static fields are supported");
                stored |= opcode == PUTSTATIC;
            } else if (opcode == RETURN && instruction != terminal) {
                throw unsupported("requires a single final return");
            }
        }
        // Let MethodCompiler verify calls, reference operations and handlers using
        // its normal linkage and frame checks. Final PUTSTATIC must stay in <clinit>.
        if (!stored) throw unsupported("requires a field store followed by return");
        checkReachability(owner, method);
    }

    private static void checkReachability(ClassNode owner, MethodNode method) throws MethodCompiler.Unsupported {
        // Follow both jump and switch edges to a fixed point, including loop backedges.
        // MethodCompiler verifies exact stack types and local types before lowering.
        final Frame<?>[] frames;
        try {
            frames = new Analyzer<>(new BasicInterpreter()).analyze(owner.name, method);
        } catch (AnalyzerException | RuntimeException failure) {
            throw unsupported("bytecode verification failed: " + failure.getMessage());
        }
        for (int i = 0; i < frames.length; i++) {
            if (frames[i] == null && method.instructions.get(i).getOpcode() >= 0)
                throw unsupported("contains unreachable instructions");
        }
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("static initializer: " + reason);
    }
}

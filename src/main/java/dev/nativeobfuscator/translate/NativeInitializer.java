package dev.nativeobfuscator.translate;

import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;

/** Validates initializers whose only effects are accesses to their own private mutable primitive fields. */
public final class NativeInitializer {
    public static final String NAME = "<clinit>";
    public static final String HELPER = "$$native$initialize";
    public static final String DESCRIPTOR = "()V";

    private NativeInitializer() {}

    public static void check(ClassNode owner, MethodNode method) throws MethodCompiler.Unsupported {
        if (!method.desc.equals(DESCRIPTOR) || method.access != ACC_STATIC
            || !method.tryCatchBlocks.isEmpty() || method.instructions.size() > 256)
            throw unsupported("requires a small static initializer without exception handlers");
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
                int sort = Type.getType(access.desc).getSort();
                if (field == null || (field.access & (ACC_PRIVATE | ACC_STATIC | ACC_FINAL | ACC_VOLATILE))
                        != (ACC_PRIVATE | ACC_STATIC) || sort < Type.BOOLEAN || sort > Type.DOUBLE)
                    throw unsupported("only own private mutable nonvolatile primitive fields are supported");
                stored |= opcode == PUTSTATIC;
            } else if (opcode == RETURN) {
                if (instruction != terminal) throw unsupported("requires a single final return");
            } else if (!(opcode == LDC && instruction instanceof LdcInsnNode literal
                    && (literal.cst instanceof Integer || literal.cst instanceof Long
                        || literal.cst instanceof Float || literal.cst instanceof Double))
                && !primitiveInstruction(opcode)) {
                throw unsupported("opcode " + opcode + " can leave the supported primitive subset");
            }
        }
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

    private static boolean primitiveInstruction(int opcode) {
        return switch (opcode) {
            case NOP, ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5,
                LCONST_0, LCONST_1, BIPUSH, SIPUSH, ILOAD, LLOAD, ISTORE, LSTORE, IINC,
                IADD, LADD, ISUB, LSUB, IMUL, LMUL, IDIV, LDIV, IREM, LREM, INEG, LNEG,
                ISHL, LSHL, ISHR, LSHR, IUSHR, LUSHR, IAND, LAND, IOR, LOR, IXOR, LXOR,
                FCONST_0, FCONST_1, FCONST_2, DCONST_0, DCONST_1, FLOAD, DLOAD, FSTORE, DSTORE,
                FADD, DADD, FSUB, DSUB, FMUL, DMUL, FDIV, DDIV, FREM, DREM, FNEG, DNEG,
                LCMP, FCMPL, FCMPG, DCMPL, DCMPG,
                IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE, IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE,
                IF_ICMPGT, IF_ICMPLE, GOTO, TABLESWITCH, LOOKUPSWITCH,
                POP, POP2, DUP, DUP_X1, DUP_X2, DUP2, DUP2_X1, DUP2_X2, SWAP,
                I2L, I2F, I2D, L2I, L2F, L2D, F2I, F2L, F2D, D2I, D2L, D2F, I2B, I2C, I2S -> true;
            default -> false;
        };
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("static initializer: " + reason);
    }
}

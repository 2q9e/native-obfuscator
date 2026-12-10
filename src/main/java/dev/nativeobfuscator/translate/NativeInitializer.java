package dev.nativeobfuscator.translate;

import java.util.BitSet;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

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
        int returnIndex = instructions.indexOf(terminal);

        // Forward edges let us check reachability in instruction order. MethodCompiler verifies the
        // types of stack operands and locals on both sides of a merge before lowering them.
        var targets = new BitSet();
        boolean reachable = true;
        boolean stored = false;
        for (var instruction : instructions) {
            int index = instructions.indexOf(instruction);
            reachable |= targets.get(index);
            int opcode = instruction.getOpcode();
            if (opcode < 0) continue;
            if (!reachable) throw unsupported("contains unreachable instructions");
            if ((opcode == GETSTATIC || opcode == PUTSTATIC) && instruction instanceof FieldInsnNode access) {
                var field = JvmBridges.declaredField(owner, access);
                int sort = Type.getType(access.desc).getSort();
                if (field == null || (field.access & (ACC_PRIVATE | ACC_STATIC | ACC_FINAL | ACC_VOLATILE))
                        != (ACC_PRIVATE | ACC_STATIC) || sort < Type.BOOLEAN || sort > Type.DOUBLE)
                    throw unsupported("only own private mutable nonvolatile primitive fields are supported");
                stored |= opcode == PUTSTATIC;
            } else if (instruction instanceof JumpInsnNode jump && primitiveBranch(opcode)) {
                int target = instructions.indexOf(jump.label);
                if (target <= index || target >= returnIndex)
                    throw unsupported("branches must target a later instruction through the final return");
                targets.set(target);
                reachable = opcode != GOTO;
            } else if (opcode == RETURN) {
                if (index != returnIndex) throw unsupported("requires a single final return");
            } else if (!(opcode == LDC && instruction instanceof LdcInsnNode literal
                    && (literal.cst instanceof Integer || literal.cst instanceof Long
                        || literal.cst instanceof Float || literal.cst instanceof Double))
                && !primitiveInstruction(opcode)) {
                throw unsupported("opcode " + opcode + " can leave the supported primitive subset");
            }
        }
        if (!stored) throw unsupported("requires a field store followed by return");
    }

    private static boolean primitiveBranch(int opcode) {
        return switch (opcode) {
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE, IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT,
                IF_ICMPLE, GOTO -> true;
            default -> false;
        };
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
                I2L, I2F, I2D, L2I, L2F, L2D, F2I, F2L, F2D, D2I, D2L, D2F, I2B, I2C, I2S -> true;
            default -> false;
        };
    }

    private static MethodCompiler.Unsupported unsupported(String reason) {
        return new MethodCompiler.Unsupported("static initializer: " + reason);
    }
}

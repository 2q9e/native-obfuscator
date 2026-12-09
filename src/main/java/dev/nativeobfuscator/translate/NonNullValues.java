package dev.nativeobfuscator.translate;

import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;
import static org.objectweb.asm.tree.analysis.BasicValue.REFERENCE_VALUE;

/** Tracks only values that are non-null on every path to an instruction. */
final class NonNullValues extends BasicInterpreter {
    private static final BasicValue PRESENT = new BasicValue(Type.getObjectType("known/nonNull"));

    NonNullValues() {
        super(ASM9);
    }

    static boolean at(Frame<BasicValue> facts, int stackIndex) {
        return facts != null && facts.getStack(stackIndex) == PRESENT;
    }

    @Override public BasicValue newParameterValue(boolean instance, int local, Type type) {
        return instance && local == 0 ? PRESENT : super.newParameterValue(instance, local, type);
    }

    @Override public BasicValue newExceptionValue(org.objectweb.asm.tree.TryCatchBlockNode block,
                                                  Frame<BasicValue> handler, Type type) {
        return PRESENT;
    }

    @Override public BasicValue newOperation(AbstractInsnNode instruction) throws AnalyzerException {
        BasicValue result = super.newOperation(instruction);
        if (instruction.getOpcode() == NEW) return PRESENT;
        if (instruction instanceof LdcInsnNode literal && !(literal.cst instanceof ConstantDynamic)
            && result == REFERENCE_VALUE) return PRESENT;
        return result;
    }

    @Override public BasicValue unaryOperation(AbstractInsnNode instruction, BasicValue value) throws AnalyzerException {
        BasicValue result = super.unaryOperation(instruction, value);
        return switch (instruction.getOpcode()) {
            case NEWARRAY, ANEWARRAY -> PRESENT;
            case CHECKCAST -> value == PRESENT ? PRESENT : result;
            default -> result;
        };
    }

    @Override public BasicValue naryOperation(AbstractInsnNode instruction, java.util.List<? extends BasicValue> values)
            throws AnalyzerException {
        return instruction.getOpcode() == MULTIANEWARRAY ? PRESENT : super.naryOperation(instruction, values);
    }

    @Override public BasicValue merge(BasicValue first, BasicValue second) {
        if (first == PRESENT && second == PRESENT) return PRESENT;
        return super.merge(first == PRESENT ? REFERENCE_VALUE : first, second == PRESENT ? REFERENCE_VALUE : second);
    }
}

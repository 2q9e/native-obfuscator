import dev.nativeobfuscator.translate.IntegerVm;
import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;
import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static org.objectweb.asm.Opcodes.*;

public final class GenerateVmChecks {
    public static void main(String[] args) throws Exception {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL, "StackFixture", null, "java/lang/Object", null);
        stackMethod(writer, "vmNop", NOP, 1, 1);
        stackMethod(writer, "vmPop", POP, 1, 0);
        stackMethod(writer, "vmPop2", POP2, 2, 0);
        stackMethod(writer, "vmSwap", SWAP, 2, 2);
        stackMethod(writer, "vmDup", DUP, 1, 2);
        stackMethod(writer, "vmDupX1", DUP_X1, 2, 3);
        stackMethod(writer, "vmDupX2", DUP_X2, 3, 4);
        stackMethod(writer, "vmDup2", DUP2, 2, 4);
        stackMethod(writer, "vmDup2X1", DUP2_X1, 3, 5);
        stackMethod(writer, "vmDup2X2", DUP2_X2, 4, 6);
        wideStackMethod(writer, "vmWidePop2", POP2, "J", "");
        wideStackMethod(writer, "vmWideDupX2", DUP_X2, "JI", "IJI");
        wideStackMethod(writer, "vmWideDup2", DUP2, "D", "DD");
        wideStackMethod(writer, "vmWideDup2X1", DUP2_X1, "ID", "DID");
        wideStackMethod(writer, "vmWideDup2X2Bottom", DUP2_X2, "JIK", "IKJIK");
        wideStackMethod(writer, "vmWideDup2X2Top", DUP2_X2, "IKJ", "JIKJ");
        wideStackMethod(writer, "vmWideDup2X2Both", DUP2_X2, "JD", "DJD");
        rawReturn(writer, "vmRawReturnZ", "(I)Z");
        rawReturn(writer, "vmRawReturnB", "(I)B");
        rawReturn(writer, "vmRawReturnC", "(I)C");
        rawReturn(writer, "vmRawReturnS", "(I)S");
        returnWithExtraStack(writer, "vmExtraInt", "(II)I", ILOAD, 0, ILOAD, 1, IRETURN);
        returnWithExtraStack(writer, "vmExtraLong", "(JD)J", DLOAD, 2, LLOAD, 0, LRETURN);
        returnWithExtraStack(writer, "vmExtraVoid", "(I)V", ILOAD, 0, 0, 0, RETURN);
        writer.visitEnd();
        Files.write(Path.of(args[0], "StackFixture.class"), writer.toByteArray());

        checkIncrements();
        checkStackDepths();
        checkLimits();
        checkControlFlow();
        checkTypedBytecode();
    }

    private static void stackMethod(ClassWriter writer, String name, int opcode, int inputs, int outputs) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "(IIII)I", null, null);
        method.visitCode();
        // Keep a word below the affected values and fold the resulting stack in order.
        method.visitIntInsn(BIPUSH, 97);
        for (int i = 0; i < inputs; i++) method.visitVarInsn(ILOAD, i);
        method.visitInsn(opcode);
        for (int i = 0; i < outputs; i++) {
            method.visitIntInsn(BIPUSH, 31);
            method.visitInsn(IMUL);
            method.visitInsn(IADD);
        }
        method.visitInsn(IRETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void rawReturn(ClassWriter writer, String name, String descriptor) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        method.visitCode();
        method.visitVarInsn(ILOAD, 0);
        method.visitInsn(IRETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void returnWithExtraStack(ClassWriter writer, String name, String descriptor,
                                             int extraLoad, int extraSlot, int resultLoad, int resultSlot, int opcode) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        method.visitCode();
        method.visitVarInsn(extraLoad, extraSlot);
        if (opcode != RETURN) method.visitVarInsn(resultLoad, resultSlot);
        method.visitInsn(opcode);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void wideStackMethod(ClassWriter writer, String name, int opcode, String inputs, String outputs) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "(JDII)J", null, null);
        method.visitCode();
        // Leave an untouched value below the permutation and hash the resulting stack top first.
        method.visitLdcInsn(103L);
        for (int i = 0; i < inputs.length(); i++) {
            switch (inputs.charAt(i)) {
                case 'J' -> method.visitVarInsn(LLOAD, 0);
                case 'D' -> method.visitVarInsn(DLOAD, 2);
                case 'I' -> method.visitVarInsn(ILOAD, 4);
                case 'K' -> method.visitVarInsn(ILOAD, 5);
                default -> throw new AssertionError(inputs);
            }
        }
        method.visitInsn(opcode);
        method.visitLdcInsn(13L);
        method.visitVarInsn(LSTORE, 6);
        String remaining = "J" + outputs;
        for (int i = remaining.length() - 1; i >= 0; i--) {
            char type = remaining.charAt(i);
            if (type == 'D') method.visitInsn(D2L);
            if (type == 'I' || type == 'K') method.visitInsn(I2L);
            method.visitVarInsn(LLOAD, 6);
            method.visitLdcInsn(31L);
            method.visitInsn(LMUL);
            method.visitInsn(LADD);
            method.visitVarInsn(LSTORE, 6);
        }
        method.visitVarInsn(LLOAD, 6);
        method.visitInsn(LRETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void checkIncrements() throws Unsupported {
        var method = constantMethod(1, 2);
        var increment = new IincInsnNode(1, 1);
        method.instructions.insert(increment);
        reject(method, "IINC reads an uninitialized local");
        increment.var = -1;
        reject(method, "invalid integer VM local index");
        increment.var = 2;
        reject(method, "invalid integer VM local index");
        increment.var = 0;
        increment.incr = Short.MIN_VALUE - 1;
        reject(method, "invalid integer VM increment operand");
        increment.incr = Short.MAX_VALUE + 1;
        reject(method, "invalid integer VM increment operand");
        increment.incr = Short.MIN_VALUE;
        compile(method);

        // Store must establish initialization for the highest legal local index.
        var high = constantMethod(1, 64);
        var first = high.instructions.getFirst();
        var store = new VarInsnNode(ISTORE, 63);
        var load = new VarInsnNode(ILOAD, 63);
        high.instructions.insert(first, store);
        high.instructions.insert(store, new IincInsnNode(63, Short.MAX_VALUE));
        high.instructions.insertBefore(high.instructions.getLast(), load);
        compile(high);
    }

    private static void checkStackDepths() throws Unsupported {
        int[][] instructions = {{I2B, 1}, {I2C, 1}, {I2S, 1}, {IDIV, 2}, {IREM, 2},
            {POP, 1}, {POP2, 2}, {SWAP, 2}, {DUP, 1}, {DUP_X1, 2}, {DUP_X2, 3},
            {DUP2, 2}, {DUP2_X1, 3}, {DUP2_X2, 4}};
        for (int[] instruction : instructions) {
            var method = constantMethod(8, 1);
            var constant = method.instructions.getFirst();
            for (int i = 1; i < instruction[1]; i++) method.instructions.insertBefore(constant, new InsnNode(ICONST_0));
            method.instructions.insertBefore(constant, new InsnNode(instruction[0]));
            reject(method, "invalid integer VM stack depth at JVM opcode " + instruction[0]);
        }

        var peak = constantMethod(64, 1);
        var tail = peak.instructions.getLast();
        for (int i = 1; i < 62; i++) peak.instructions.insertBefore(tail, new InsnNode(ICONST_0));
        peak.instructions.insertBefore(tail, new InsnNode(DUP2_X2));
        for (int i = 0; i < 63; i++) peak.instructions.insertBefore(tail, new InsnNode(POP));
        compile(peak);
        peak.maxStack = 63;
        reject(peak, "stack exceeds declared maxStack");
    }

    private static void checkControlFlow() throws Unsupported {
        var badTarget = constantMethod(1, 1);
        var missing = new LabelNode();
        badTarget.instructions.insert(new JumpInsnNode(GOTO, missing));
        reject(badTarget, "invalid integer VM jump target");
        badTarget.instructions.add(missing);
        reject(badTarget, "invalid integer VM jump target");

        var merged = new MethodNode(ACC_STATIC, "merge", "(I)I", null, null);
        merged.maxStack = 1;
        merged.maxLocals = 2;
        var join = new LabelNode();
        merged.instructions.add(new VarInsnNode(ILOAD, 0));
        merged.instructions.add(new JumpInsnNode(IFEQ, join));
        merged.instructions.add(new InsnNode(ICONST_1));
        var store = new VarInsnNode(ISTORE, 1);
        merged.instructions.add(store);
        merged.instructions.add(join);
        var load = new VarInsnNode(ILOAD, 1);
        merged.instructions.add(load);
        merged.instructions.add(new InsnNode(IRETURN));
        reject(merged, "ILOAD reads an uninitialized local");
        merged.instructions.remove(store);
        load.var = 0;
        reject(merged, "inconsistent integer VM stack depth");
    }

    private static void checkTypedBytecode() throws Unsupported {
        var badLookup = new MethodNode(ACC_STATIC, "switchTest", "(I)I", null, null);
        badLookup.maxLocals = 1;
        badLookup.maxStack = 1;
        var end = new LabelNode();
        badLookup.instructions.add(new VarInsnNode(ILOAD, 0));
        badLookup.instructions.add(new LookupSwitchInsnNode(end, new int[]{4, -4}, new LabelNode[]{end, end}));
        badLookup.instructions.add(end);
        badLookup.instructions.add(new InsnNode(ICONST_0));
        badLookup.instructions.add(new InsnNode(IRETURN));
        reject(badLookup, "lookupswitch keys must increase");

        var badWide = new MethodNode(ACC_STATIC, "wideTest", "(JI)J", null, null);
        badWide.maxLocals = 3;
        badWide.maxStack = 4;
        badWide.instructions.add(new VarInsnNode(LLOAD, 0));
        badWide.instructions.add(new VarInsnNode(ILOAD, 2));
        badWide.instructions.add(new InsnNode(LADD));
        badWide.instructions.add(new InsnNode(LRETURN));
        reject(badWide, "type verification failed");

        var malformedPermutation = new MethodNode(ACC_STATIC, "malformedPermutation", "()J", null, null);
        malformedPermutation.visitInsn(LCONST_0);
        malformedPermutation.visitInsn(DUP);
        malformedPermutation.visitInsn(LRETURN);
        malformedPermutation.visitMaxs(4, 0);
        reject(malformedPermutation, "type verification failed");

        var invalidReceiver = new MethodNode(0, "invalidReceiver", "()I", null, null);
        invalidReceiver.visitVarInsn(ILOAD, 0);
        invalidReceiver.visitInsn(IRETURN);
        invalidReceiver.visitMaxs(1, 1);
        reject(invalidReceiver, "type verification failed");

        var invalidVoid = constantMethod(1, 1);
        invalidVoid.desc = "(I)V";
        reject(invalidVoid, "return does not match its signature");
    }

    private static void checkLimits() throws Unsupported {
        var instructions = constantMethod(1, 1);
        for (int i = 0; i < 254; i++) instructions.instructions.insert(new InsnNode(NOP));
        compile(instructions);
        instructions.instructions.insert(new InsnNode(NOP));
        reject(instructions, "instruction limit exceeded");

        var nodes = constantMethod(1, 1);
        for (int i = 0; i < 1022; i++) nodes.instructions.insert(new LabelNode());
        compile(nodes);
        nodes.instructions.insert(new LabelNode());
        reject(nodes, "tree node limit exceeded");
    }

    private static MethodNode constantMethod(int maxStack, int maxLocals) {
        var method = new MethodNode(ACC_STATIC, "kernel", "(I)I", null, null);
        method.visitInsn(ICONST_0);
        method.visitInsn(IRETURN);
        method.visitMaxs(maxStack, maxLocals);
        return method;
    }

    private static void compile(MethodNode method) throws Unsupported {
        var owner = new ClassNode();
        owner.name = "VerificationFixture";
        IntegerVm.compile(owner, method, "vm_check", 0);
    }

    private static void reject(MethodNode method, String reason) {
        try {
            compile(method);
        } catch (Unsupported expected) {
            if (expected.getMessage().contains(reason)) return;
            throw new AssertionError("Expected " + reason + ", got " + expected.getMessage(), expected);
        }
        throw new AssertionError("Expected rejection: " + reason);
    }
}

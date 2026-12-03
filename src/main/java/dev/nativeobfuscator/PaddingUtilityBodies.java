package dev.nativeobfuscator;

import java.util.Objects;
import java.util.Random;
import org.objectweb.asm.Label;
import org.objectweb.asm.tree.MethodNode;
import static org.objectweb.asm.Opcodes.*;

/** Small primitive utility bodies for generated padding classes. */
final class PaddingUtilityBodies {
    private static final int FAMILY_COUNT = 10;
    private static final int MAX_COMPLEXITY = 16;
    private static final int MAX_STAGES = 24;
    private PaddingUtilityBodies() {}

    /**
     * Builds one public static utility method. Exactly one value is consumed from {@code random};
     * the method's bounded implementation details come from a private deterministic stream.
     */
    static MethodNode create(int index, Random random, int complexity) {
        if (index < 0) throw new IllegalArgumentException("utility index must not be negative");
        Objects.requireNonNull(random, "random");
        int bound = Math.max(1, Math.min(MAX_COMPLEXITY, complexity));
        Random bodyRandom = new Random(random.nextLong());
        int family = index % FAMILY_COUNT;
        int ordinal = index / FAMILY_COUNT;
        int encodedStages = encodedStageCount(family, ordinal);
        int phase = ordinal % MAX_STAGES;
        int stages = Math.min(MAX_STAGES - encodedStages, phase + bodyRandom.nextInt(bound));
        return switch (family) {
            case 0 -> sumWindow(index, stages, bodyRandom);
            case 1 -> countBand(index, stages, bodyRandom);
            case 2 -> findSample(index, stages, bodyRandom);
            case 3 -> weightedFold(index, stages, bodyRandom);
            case 4 -> maximumWindow(index, stages, bodyRandom);
            case 5 -> meanWindow(index, stages, bodyRandom);
            case 6 -> byteChecksum(index, stages, bodyRandom);
            case 7 -> orderedWindow(index, stages, bodyRandom);
            case 8 -> clampValue(index, stages, bodyRandom);
            default -> mixPair(index, stages, bodyRandom);
        };
    }

    private static MethodNode begin(String name, String descriptor) {
        var method = new MethodNode(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        method.visitCode();
        return method;
    }

    private static MethodNode end(MethodNode method) {
        method.visitMaxs(0, 0);
        method.visitEnd();
        return method;
    }

    private static String methodName(String operation, int index) {
        return operation + index;
    }

    private static void clampStart(MethodNode method, int argument, int local) {
        Label nonnegative = new Label();
        Label done = new Label();
        method.visitVarInsn(ILOAD, argument);
        method.visitJumpInsn(IFGE, nonnegative);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, local);
        method.visitJumpInsn(GOTO, done);
        method.visitLabel(nonnegative);
        method.visitVarInsn(ILOAD, argument);
        method.visitVarInsn(ISTORE, local);
        method.visitLabel(done);
    }

    private static void loopLimit(MethodNode method, int indexLocal, int arrayLocal, int endArgument, Label done) {
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitVarInsn(ILOAD, endArgument);
        method.visitJumpInsn(IF_ICMPGE, done);
        arrayLimit(method, indexLocal, arrayLocal, done);
    }

    private static void arrayLimit(MethodNode method, int indexLocal, int arrayLocal, Label done) {
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitVarInsn(ALOAD, arrayLocal);
        method.visitInsn(ARRAYLENGTH);
        method.visitJumpInsn(IF_ICMPGE, done);
    }

    private static void advanceByStride(MethodNode method, int indexLocal, int arrayLocal, int stride, Label done) {
        method.visitVarInsn(ALOAD, arrayLocal);
        method.visitInsn(ARRAYLENGTH);
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitInsn(ISUB);
        method.visitLdcInsn(stride);
        method.visitJumpInsn(IF_ICMPLE, done);
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitLdcInsn(stride);
        method.visitInsn(IADD);
        method.visitVarInsn(ISTORE, indexLocal);
    }

    private static void advanceByLocalStride(MethodNode method, int indexLocal, int arrayLocal, int strideLocal,
                                             Label done) {
        method.visitVarInsn(ALOAD, arrayLocal);
        method.visitInsn(ARRAYLENGTH);
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitInsn(ISUB);
        method.visitVarInsn(ILOAD, strideLocal);
        method.visitJumpInsn(IF_ICMPLE, done);
        method.visitVarInsn(ILOAD, indexLocal);
        method.visitVarInsn(ILOAD, strideLocal);
        method.visitInsn(IADD);
        method.visitVarInsn(ISTORE, indexLocal);
    }

    private static int[] intPlan(Random random, int ordinal, int extraStages) {
        int[] operations = encodedPlan(random, ordinal, 7, encodedStageCount(0, ordinal), extraStages);
        int[] plan = new int[operations.length * 2];
        for (int i = 0; i < operations.length; i++) {
            plan[i * 2] = operations[i];
            plan[i * 2 + 1] = switch (operations[i]) {
                case 0 -> random.nextInt(33) - 16;
                case 1, 5 -> random.nextInt(255) + 1;
                case 2 -> random.nextInt(7) + 2;
                case 3, 4 -> random.nextInt(3) + 1;
                default -> random.nextInt(15) + 2;
            };
        }
        return plan;
    }

    private static int[] encodedPlan(Random random, int ordinal, int radix, int encodedStages, int extraStages) {
        int[] plan = new int[encodedStages + extraStages];
        int value = ordinal;
        for (int i = 0; i < encodedStages; i++) {
            plan[i] = value % radix;
            value /= radix;
        }
        for (int i = encodedStages; i < plan.length; i++) plan[i] = random.nextInt(radix);
        return plan;
    }

    private static int encodedStageCount(int family, int ordinal) {
        if (ordinal == 0) return 0;
        return switch (family) {
            case 3, 5 -> 7;
            case 9 -> 6;
            default -> 6;
        };
    }

    private static void intProjection(MethodNode method, int local, int[] plan) {
        for (int i = 0; i < plan.length; i += 2) {
            int operation = plan[i];
            int operand = plan[i + 1];
            method.visitVarInsn(ILOAD, local);
            method.visitLdcInsn(operand);
            switch (operation) {
                case 0 -> method.visitInsn(IADD);
                case 1 -> method.visitInsn(IXOR);
                case 2 -> method.visitInsn(IMUL);
                case 3 -> method.visitInsn(ISHL);
                case 4 -> method.visitInsn(ISHR);
                case 5 -> method.visitInsn(IAND);
                default -> method.visitInsn(IREM);
            }
            method.visitVarInsn(ISTORE, local);
        }
    }

    private static MethodNode sumWindow(int index, int stages, Random random) {
        var method = begin(methodName("sumWindow", index), "([III)J");
        clampStart(method, 1, 3);
        method.visitInsn(LCONST_0);
        method.visitVarInsn(LSTORE, 5);
        int stride = 1;
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label done = new Label();
        method.visitLabel(loop);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 4);
        intProjection(method, 4, plan);
        method.visitVarInsn(LLOAD, 5);
        method.visitVarInsn(ILOAD, 4);
        method.visitInsn(I2L);
        method.visitInsn(LADD);
        method.visitVarInsn(LSTORE, 5);
        advanceByStride(method, 3, 0, stride, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(LLOAD, 5);
        method.visitInsn(LRETURN);
        return end(method);
    }

    private static MethodNode countBand(int index, int stages, Random random) {
        var method = begin(methodName("countBand", index), "([III)I");
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 3);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 4);
        int stride = 1;
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label next = new Label();
        Label add = new Label();
        Label done = new Label();
        method.visitLabel(loop);
        arrayLimit(method, 3, 0, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 5);
        intProjection(method, 5, plan);
        method.visitVarInsn(ILOAD, 5);
        method.visitVarInsn(ILOAD, 1);
        method.visitJumpInsn(IF_ICMPLT, next);
        method.visitVarInsn(ILOAD, 5);
        method.visitVarInsn(ILOAD, 2);
        method.visitJumpInsn(IF_ICMPLE, add);
        method.visitJumpInsn(GOTO, next);
        method.visitLabel(add);
        method.visitIincInsn(4, 1);
        method.visitLabel(next);
        advanceByStride(method, 3, 0, stride, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(ILOAD, 4);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode findSample(int index, int stages, Random random) {
        var method = begin(methodName("findSample", index), "([III)I");
        clampStart(method, 2, 3);
        int stride = 1 + random.nextInt(4);
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label done = new Label();
        Label next = new Label();
        method.visitLabel(loop);
        arrayLimit(method, 3, 0, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 4);
        intProjection(method, 4, plan);
        method.visitVarInsn(ILOAD, 4);
        method.visitVarInsn(ILOAD, 1);
        method.visitJumpInsn(IF_ICMPNE, next);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IRETURN);
        method.visitLabel(next);
        advanceByStride(method, 3, 0, stride, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitInsn(ICONST_M1);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode weightedFold(int index, int stages, Random random) {
        var method = begin(methodName("weightedFold", index), "([JII)J");
        clampStart(method, 1, 3);
        method.visitVarInsn(ILOAD, 2);
        Label validStride = new Label();
        method.visitJumpInsn(IFGT, validStride);
        method.visitInsn(ICONST_1);
        method.visitVarInsn(ISTORE, 4);
        Label strideReady = new Label();
        method.visitJumpInsn(GOTO, strideReady);
        method.visitLabel(validStride);
        method.visitVarInsn(ILOAD, 2);
        method.visitVarInsn(ISTORE, 4);
        method.visitLabel(strideReady);
        method.visitInsn(LCONST_0);
        method.visitVarInsn(LSTORE, 5);
        int[] plan = encodedPlan(random, index / FAMILY_COUNT, 5, encodedStageCount(3, index / FAMILY_COUNT), stages);
        Label loop = new Label();
        Label done = new Label();
        method.visitLabel(loop);
        method.visitVarInsn(ILOAD, 3);
        method.visitVarInsn(ALOAD, 0);
        method.visitInsn(ARRAYLENGTH);
        method.visitJumpInsn(IF_ICMPGE, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(LALOAD);
        method.visitVarInsn(LSTORE, 7);
        longProjection(method, 7, plan, random);
        method.visitVarInsn(LLOAD, 5);
        method.visitVarInsn(LLOAD, 7);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(ICONST_1);
        method.visitInsn(IADD);
        method.visitInsn(I2L);
        method.visitInsn(LMUL);
        method.visitInsn(LADD);
        method.visitVarInsn(LSTORE, 5);
        advanceByLocalStride(method, 3, 0, 4, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(LLOAD, 5);
        method.visitInsn(LRETURN);
        return end(method);
    }

    private static void longProjection(MethodNode method, int local, int[] plan, Random random) {
        for (int operation : plan) {
            method.visitVarInsn(LLOAD, local);
            switch (operation) {
                case 0 -> {
                    method.visitLdcInsn((long) random.nextInt(101) - 50L);
                    method.visitInsn(LADD);
                }
                case 1 -> {
                    method.visitLdcInsn(random.nextLong());
                    method.visitInsn(LXOR);
                }
                case 2 -> {
                    method.visitLdcInsn((long) (random.nextInt(15) * 2 + 3));
                    method.visitInsn(LMUL);
                }
                case 3 -> {
                    method.visitLdcInsn(random.nextInt(5) + 1);
                    method.visitInsn(LSHL);
                }
                default -> {
                    method.visitLdcInsn(random.nextInt(5) + 1);
                    method.visitInsn(LSHR);
                }
            }
            method.visitVarInsn(LSTORE, local);
        }
    }

    private static MethodNode maximumWindow(int index, int stages, Random random) {
        var method = begin(methodName("maximumWindow", index), "([III)I");
        clampStart(method, 1, 3);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 4);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 5);
        int stride = 1 + random.nextInt(4);
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label done = new Label();
        Label setFirst = new Label();
        Label next = new Label();
        method.visitLabel(loop);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 6);
        intProjection(method, 6, plan);
        method.visitVarInsn(ILOAD, 5);
        method.visitJumpInsn(IFEQ, setFirst);
        method.visitVarInsn(ILOAD, 6);
        method.visitVarInsn(ILOAD, 4);
        method.visitJumpInsn(IF_ICMPLE, next);
        method.visitLabel(setFirst);
        method.visitVarInsn(ILOAD, 6);
        method.visitVarInsn(ISTORE, 4);
        method.visitInsn(ICONST_1);
        method.visitVarInsn(ISTORE, 5);
        method.visitLabel(next);
        advanceByStride(method, 3, 0, stride, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(ILOAD, 4);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode meanWindow(int index, int stages, Random random) {
        var method = begin(methodName("meanWindow", index), "([DII)D");
        clampStart(method, 1, 3);
        method.visitInsn(DCONST_0);
        method.visitVarInsn(DSTORE, 4);
        method.visitInsn(ICONST_0);
        method.visitVarInsn(ISTORE, 6);
        int stride = 1 + random.nextInt(4);
        int[] plan = encodedPlan(random, index / FAMILY_COUNT, 4, encodedStageCount(5, index / FAMILY_COUNT), stages);
        Label loop = new Label();
        Label done = new Label();
        Label nonempty = new Label();
        method.visitLabel(loop);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(DALOAD);
        method.visitVarInsn(DSTORE, 7);
        doubleProjection(method, 7, plan, random);
        method.visitVarInsn(DLOAD, 4);
        method.visitVarInsn(DLOAD, 7);
        method.visitInsn(DADD);
        method.visitVarInsn(DSTORE, 4);
        method.visitIincInsn(6, 1);
        advanceByStride(method, 3, 0, stride, done);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(ILOAD, 6);
        method.visitJumpInsn(IFNE, nonempty);
        method.visitInsn(DCONST_0);
        method.visitInsn(DRETURN);
        method.visitLabel(nonempty);
        method.visitVarInsn(DLOAD, 4);
        method.visitVarInsn(ILOAD, 6);
        method.visitInsn(I2D);
        method.visitInsn(DDIV);
        method.visitInsn(DRETURN);
        return end(method);
    }

    private static void doubleProjection(MethodNode method, int local, int[] plan, Random random) {
        for (int operation : plan) {
            method.visitVarInsn(DLOAD, local);
            switch (operation) {
                case 0 -> {
                    method.visitLdcInsn((random.nextInt(25) + 1) / 10.0);
                    method.visitInsn(DADD);
                }
                case 1 -> {
                    method.visitLdcInsn((random.nextInt(10) + 1) / 4.0);
                    method.visitInsn(DMUL);
                }
                case 2 -> {
                    method.visitLdcInsn((random.nextInt(25) + 1) / 10.0);
                    method.visitInsn(DSUB);
                }
                default -> {
                    method.visitLdcInsn((random.nextInt(10) + 1) / 4.0);
                    method.visitInsn(DDIV);
                }
            }
            method.visitVarInsn(DSTORE, local);
        }
    }

    private static MethodNode byteChecksum(int index, int stages, Random random) {
        var method = begin(methodName("byteChecksum", index), "([BII)I");
        clampStart(method, 1, 3);
        method.visitLdcInsn(0x811c9dc5);
        method.visitVarInsn(ISTORE, 4);
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label done = new Label();
        method.visitLabel(loop);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ILOAD, 4);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(BALOAD);
        method.visitIntInsn(SIPUSH, 255);
        method.visitInsn(IAND);
        method.visitInsn(IXOR);
        method.visitLdcInsn(16777619);
        method.visitInsn(IMUL);
        method.visitVarInsn(ISTORE, 4);
        intProjection(method, 4, plan);
        method.visitIincInsn(3, 1);
        method.visitJumpInsn(GOTO, loop);
        method.visitLabel(done);
        method.visitVarInsn(ILOAD, 4);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode orderedWindow(int index, int stages, Random random) {
        boolean ascending = random.nextBoolean();
        String direction = ascending ? "orderedAscending" : "orderedDescending";
        var method = begin(methodName(direction, index), "([III)Z");
        clampStart(method, 1, 3);
        int[] plan = intPlan(random, index / FAMILY_COUNT, stages);
        Label loop = new Label();
        Label done = new Label();
        Label violation = new Label();
        method.visitLabel(loop);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 4);
        intProjection(method, 4, plan);
        method.visitIincInsn(3, 1);
        Label compare = new Label();
        method.visitLabel(compare);
        loopLimit(method, 3, 0, 2, done);
        method.visitVarInsn(ALOAD, 0);
        method.visitVarInsn(ILOAD, 3);
        method.visitInsn(IALOAD);
        method.visitVarInsn(ISTORE, 5);
        intProjection(method, 5, plan);
        method.visitVarInsn(ILOAD, 5);
        method.visitVarInsn(ILOAD, 4);
        method.visitJumpInsn(ascending ? IF_ICMPLT : IF_ICMPGT, violation);
        method.visitVarInsn(ILOAD, 5);
        method.visitVarInsn(ISTORE, 4);
        method.visitIincInsn(3, 1);
        method.visitJumpInsn(GOTO, compare);
        method.visitLabel(violation);
        method.visitInsn(ICONST_0);
        method.visitInsn(IRETURN);
        method.visitLabel(done);
        method.visitInsn(ICONST_1);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode clampValue(int index, int stages, Random random) {
        var method = begin(methodName("clampValue", index), "(III)I");
        intProjection(method, 0, intPlan(random, index / FAMILY_COUNT, stages));
        Label ordered = new Label();
        Label boundsReady = new Label();
        method.visitVarInsn(ILOAD, 1);
        method.visitVarInsn(ILOAD, 2);
        method.visitJumpInsn(IF_ICMPLE, ordered);
        method.visitVarInsn(ILOAD, 1);
        method.visitVarInsn(ISTORE, 3);
        method.visitVarInsn(ILOAD, 2);
        method.visitVarInsn(ISTORE, 1);
        method.visitVarInsn(ILOAD, 3);
        method.visitVarInsn(ISTORE, 2);
        method.visitLabel(ordered);
        method.visitVarInsn(ILOAD, 0);
        method.visitVarInsn(ILOAD, 1);
        method.visitJumpInsn(IF_ICMPGE, boundsReady);
        method.visitVarInsn(ILOAD, 1);
        method.visitInsn(IRETURN);
        method.visitLabel(boundsReady);
        method.visitVarInsn(ILOAD, 0);
        method.visitVarInsn(ILOAD, 2);
        Label within = new Label();
        method.visitJumpInsn(IF_ICMPLE, within);
        method.visitVarInsn(ILOAD, 2);
        method.visitInsn(IRETURN);
        method.visitLabel(within);
        method.visitVarInsn(ILOAD, 0);
        method.visitInsn(IRETURN);
        return end(method);
    }

    private static MethodNode mixPair(int index, int stages, Random random) {
        var method = begin(methodName("mixPair", index), "(JJ)J");
        method.visitVarInsn(LLOAD, 0);
        method.visitVarInsn(LLOAD, 2);
        method.visitInsn(LXOR);
        method.visitVarInsn(LSTORE, 4);
        int[] plan = encodedPlan(random, index / FAMILY_COUNT, 6, encodedStageCount(9, index / FAMILY_COUNT), stages);
        for (int operation : plan) {
            method.visitVarInsn(LLOAD, 4);
            switch (operation) {
                case 0 -> {
                    method.visitVarInsn(LLOAD, 0);
                    method.visitInsn(LADD);
                }
                case 1 -> {
                    method.visitVarInsn(LLOAD, 2);
                    method.visitInsn(LXOR);
                }
                case 2 -> {
                    method.visitLdcInsn(random.nextLong() | 1L);
                    method.visitInsn(LMUL);
                }
                case 3 -> {
                    method.visitLdcInsn(random.nextInt(31) + 1);
                    method.visitInsn(LSHL);
                }
                case 4 -> {
                    method.visitLdcInsn(random.nextInt(31) + 1);
                    method.visitInsn(LSHR);
                }
                default -> {
                    method.visitVarInsn(LLOAD, 0);
                    method.visitInsn(LSUB);
                }
            }
            method.visitVarInsn(LSTORE, 4);
        }
        method.visitVarInsn(LLOAD, 4);
        method.visitInsn(LRETURN);
        return end(method);
    }
}

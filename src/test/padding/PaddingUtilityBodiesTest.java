package dev.nativeobfuscator;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicVerifier;
import static org.objectweb.asm.Opcodes.*;

/** Focused verification and execution checks for generated utility methods. */
public final class PaddingUtilityBodiesTest {
    private static final String FIXTURE = "dev/nativeobfuscator/PaddingBodiesFixture";
    private static int assertions;

    private PaddingUtilityBodiesTest() {}

    public static void main(String[] args) throws Exception {
        var first = generate(new Random(0x5eed1234L), 40);
        var repeated = generate(new Random(0x5eed1234L), 40);
        byte[] firstBytes = classBytes(first);
        require(Arrays.equals(firstBytes, classBytes(repeated)), "same seed produced different methods");
        require(!Arrays.equals(firstBytes, classBytes(generate(new Random(0x5eed1235L), 40))),
            "different seed did not change method bodies");

        var normalized = new HashSet<String>();
        var parsed = new ClassNode();
        new ClassReader(firstBytes).accept(parsed, 0);
        for (MethodNode method : parsed.methods) {
            new Analyzer<>(new BasicVerifier()).analyze(FIXTURE, method);
            require(normalized.add(normalize(method)), "duplicate normalized body: " + method.name + method.desc);
        }
        var largeNormalized = new HashSet<String>();
        for (MethodNode method : generate(new Random(0x5eed1234L), 1000)) {
            require(largeNormalized.add(normalize(method)), "duplicate body at the 1,000-method scale: " + method.name);
        }

        Class<?> fixture = new Loader().define(firstBytes);
        executeRepresentatives(fixture);
        executeEdgeCases(fixture);
        verifyRandomConsumption();
        verifyLimits();
        verifyInvalidIndex();
        System.out.println("Padding utility body checks passed: methods=" + first.size() + " assertions=" + assertions);
    }

    private static List<MethodNode> generate(Random random, int count) {
        var methods = new ArrayList<MethodNode>();
        for (int index = 0; index < count; index++) {
            methods.add(PaddingUtilityBodies.create(index, random, 1));
        }
        return methods;
    }

    private static byte[] classBytes(List<MethodNode> methods) {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, FIXTURE, null, "java/lang/Object", null);
        for (MethodNode method : methods) method.accept(writer.visitMethod(method.access, method.name, method.desc, method.signature, null));
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static String normalize(MethodNode method) {
        var result = new StringBuilder(method.desc).append(':');
        for (AbstractInsnNode instruction : method.instructions) {
            if (instruction.getOpcode() >= 0) result.append(instruction.getOpcode()).append(',');
        }
        return result.toString();
    }

    private static void executeRepresentatives(Class<?> fixture) throws Exception {
        int[] integers = {1, 4, 2, 8, 3, 7};
        for (int index = 0; index < 10; index++) {
            Method method = methodForIndex(fixture, index);
            Object[] arguments = switch (index) {
                case 0 -> new Object[] {new int[] {1, 4, 2, 8}, 0, 4};
                case 1 -> new Object[] {integers, 2, 6};
                case 2 -> new Object[] {integers, 1, 0};
                case 3 -> new Object[] {new long[] {2, 3, 5, 7, 11}, 0, 2};
                case 4 -> new Object[] {new int[] {9, 1, 2, 8}, 0, 4};
                case 5 -> new Object[] {new double[] {2.5, 2.5, 2.5, 2.5}, 0, 4};
                case 6 -> new Object[] {new byte[] {1, -3, 5, 9}, 0, 4};
                case 7 -> {
                    boolean descending = method.getName().startsWith("orderedDescending");
                    int[] ordered = descending ? new int[] {4, 3, 2, 1} : new int[] {1, 2, 3, 4};
                    yield new Object[] {ordered, 0, ordered.length};
                }
                case 8 -> new Object[] {7, 0, 5};
                default -> new Object[] {17L, -23L};
            };
            Object result = method.invoke(null, arguments);
            Object repeated = method.invoke(null, arguments);
            require(Objects.deepEquals(result, repeated), "method execution was not repeatable: " + method.getName());
            switch (index) {
                case 0 -> require(result.equals(15L), "sum window result: " + result);
                case 1 -> require(result.equals(3), "band count result: " + result);
                case 2 -> require(result.equals(0), "first sample result: " + result);
                case 3 -> require(result.equals(72L), "weighted fold result: " + result);
                case 4 -> require(result.equals(9), "maximum result: " + result);
                case 5 -> require(Math.abs((Double) result - 2.5) < 1e-12, "mean result: " + result);
                case 7 -> require(result.equals(Boolean.TRUE), "ordered window result: " + result);
                case 8 -> require(result.equals(5), "clamp result: " + result);
                default -> { /* The hash and mixing methods are checked for deterministic execution. */ }
            }
        }
    }

    private static void executeEdgeCases(Class<?> fixture) throws Exception {
        Method sum = methodForIndex(fixture, 0);
        require(sum.invoke(null, new int[] {1, 2, 3}, 2, 1).equals(0L), "empty sum window");
        Method weighted = methodForIndex(fixture, 3);
        require(weighted.invoke(null, new long[] {2, 3, 5, 7, 11}, 1, Integer.MAX_VALUE).equals(6L),
            "large stride must exit without wrapping the index");
        Method mean = methodForIndex(fixture, 5);
        require(mean.invoke(null, new double[] {1.0, 2.0}, 2, 2).equals(0.0), "empty mean window");
        Method ordered = methodForIndex(fixture, 7);
        require(ordered.invoke(null, new int[] {1, 2}, 4, 8).equals(Boolean.TRUE), "empty ordered window");
    }

    private static Method methodForIndex(Class<?> fixture, int index) {
        return Arrays.stream(fixture.getDeclaredMethods())
            .filter(candidate -> isMethodForIndex(candidate, index))
            .findFirst().orElseThrow(() -> new AssertionError("missing method for utility index " + index));
    }

    private static boolean isMethodForIndex(Method method, int index) {
        String name = method.getName();
        String suffix = Integer.toString(index);
        if (name.startsWith("orderedAscending")) return name.substring("orderedAscending".length()).equals(suffix);
        if (name.startsWith("orderedDescending")) return name.substring("orderedDescending".length()).equals(suffix);
        String prefix = switch (index % 10) {
            case 0 -> "sumWindow";
            case 1 -> "countBand";
            case 2 -> "findSample";
            case 3 -> "weightedFold";
            case 4 -> "maximumWindow";
            case 5 -> "meanWindow";
            case 6 -> "byteChecksum";
            case 8 -> "clampValue";
            default -> "mixPair";
        };
        return name.substring(Math.min(name.length(), prefix.length())).equals(suffix)
            && name.startsWith(prefix);
    }

    private static void verifyRandomConsumption() {
        long seed = 9347351L;
        Random actual = new Random(seed);
        Random expected = new Random(seed);
        for (int index = 0; index < 30; index++) {
            PaddingUtilityBodies.create(index, actual, index % 5);
            expected.nextLong();
        }
        require(actual.nextLong() == expected.nextLong(), "create must consume exactly one parent random value");
    }

    private static void verifyLimits() throws Exception {
        MethodNode method = PaddingUtilityBodies.create(987654321, new Random(17L), Integer.MAX_VALUE);
        require(method.instructions.size() < 2500, "complexity cap allowed an oversized method");
        var parsed = new ClassNode();
        new ClassReader(classBytes(List.of(method))).accept(parsed, 0);
        new Analyzer<>(new BasicVerifier()).analyze(FIXTURE, parsed.methods.getFirst());
    }

    private static void verifyInvalidIndex() {
        try {
            PaddingUtilityBodies.create(-1, new Random(1L), 1);
            throw new AssertionError("negative index accepted");
        } catch (IllegalArgumentException expected) {
            assertions++;
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        assertions++;
    }

    private static final class Loader extends ClassLoader {
        Class<?> define(byte[] bytes) { return defineClass(null, bytes, 0, bytes.length); }
    }
}

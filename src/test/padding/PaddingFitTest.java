package dev.nativeobfuscator;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

public final class PaddingFitTest {
    public static void main(String[] args) {
        checkBoundsAndSparsePeers();
        checkDeterminismAndDiversity();
        checkNativeCompatibility();
        checkDistance();
        checkInvalidArguments();
        System.out.println("Padding shape calibration checks passed");
    }

    private static void checkBoundsAndSparsePeers() {
        var sparse = new PaddingFit.Shape(0, -4, 0, 0);
        for (int ordinal = 0; ordinal < 12; ordinal++) {
            var target = PaddingFit.target(sparse, 0, ordinal, 12, new Random(ordinal));
            check(target.bytes() >= 64 && target.bytes() <= 128 * 1024 * 1024, "Sparse byte target out of bounds");
            check(target.fields() >= 0 && target.fields() <= 64, "Sparse field target out of bounds");
            check(target.methods() >= 2 && target.methods() <= 64, "Sparse method target out of bounds");
            check(target.natives() >= 1 && target.natives() < target.methods(),
                "Sparse target lacks Java/native bodies");
        }

        var extreme = PaddingFit.target(new PaddingFit.Shape(Integer.MAX_VALUE, 100, 100, 100),
            32, 0, 1, new Random(7));
        check(extreme.bytes() <= 128 * 1024 * 1024, "Extreme byte target was not capped");
        check(extreme.fields() == 64, "Extreme field target was not capped");
        check(extreme.methods() == 64 && extreme.natives() == 63,
            "Extreme method/native targets were not capped compatibly");
    }

    private static void checkDeterminismAndDiversity() {
        var peer = new PaddingFit.Shape(4_000, 4, 8, 2);
        List<PaddingFit.Shape> first = targets(peer, 1, 64, 91);
        List<PaddingFit.Shape> repeated = targets(peer, 1, 64, 91);
        check(first.equals(repeated), "Same random seed and call order changed target shapes");
        check(new HashSet<>(first).size() >= 24, "A narrow peer pool produced too few distinct shapes");

        Set<Integer> byteCounts = new HashSet<>();
        Set<Integer> fieldCounts = new HashSet<>();
        Set<Integer> methodCounts = new HashSet<>();
        for (var shape : first) {
            byteCounts.add(shape.bytes());
            fieldCounts.add(shape.fields());
            methodCounts.add(shape.methods());
            check(Math.abs(shape.bytes() - peer.bytes()) <= peer.bytes() * 35 / 100,
                "Byte target moved too far from its peer");
            check(Math.abs(shape.fields() - peer.fields()) <= 6, "Field target moved too far from its peer");
            check(Math.abs(shape.methods() - peer.methods()) <= 4, "Method target moved too far from its peer");
        }
        check(byteCounts.size() > 12, "Byte targets did not vary");
        check(fieldCounts.size() > 4, "Field targets did not vary");
        check(methodCounts.size() > 4, "Method targets did not vary");
    }

    private static void checkNativeCompatibility() {
        for (int ordinal = 0; ordinal < 32; ordinal++) {
            var target = PaddingFit.target(new PaddingFit.Shape(2_400, 7, 10, 4), 2,
                ordinal, 32, new Random(ordinal + 13));
            check(target.natives() == 4, "A feasible peer native count was not retained");
            check(target.methods() >= target.natives() + 1, "Target lost its Java body");
        }

        var noNativePeer = PaddingFit.target(new PaddingFit.Shape(1_200, 2, 5, 0), 4,
            0, 1, new Random(3));
        check(noNativePeer.natives() == 1 && noNativePeer.methods() >= 2,
            "Sparse native count did not produce a compatible minimum");

        var saturated = PaddingFit.target(new PaddingFit.Shape(1_200, 2, 64, 64), 4,
            0, 1, new Random(3));
        check(saturated.natives() == 63 && saturated.methods() == 64,
            "Infeasible native count was not clamped to leave a Java method");
    }

    private static void checkDistance() {
        var target = new PaddingFit.Shape(2_000, 4, 8, 2);
        check(PaddingFit.distance(target, target) == 0, "Exact shape has nonzero distance");
        check(PaddingFit.distance(target, new PaddingFit.Shape(2_050, 4, 8, 2))
            < PaddingFit.distance(target, new PaddingFit.Shape(2_500, 4, 8, 2)), "Distance ignored byte-size error");
        check(PaddingFit.distance(target, new PaddingFit.Shape(2_000, 4, 9, 2)) > 0,
            "Distance ignored method-count error");
        check(PaddingFit.distance(target, new PaddingFit.Shape(2_000, 5, 8, 2)) > 0,
            "Distance ignored field-count error");
        check(PaddingFit.distance(target, new PaddingFit.Shape(2_000, 4, 8, 3)) > 0,
            "Distance ignored native-count error");
        var different = new PaddingFit.Shape(1_500, 2, 12, 5);
        check(PaddingFit.distance(target, different) == PaddingFit.distance(different, target),
            "Distance is not symmetric");
        long extreme = PaddingFit.distance(new PaddingFit.Shape(Integer.MIN_VALUE, Integer.MIN_VALUE,
            Integer.MIN_VALUE, Integer.MIN_VALUE), new PaddingFit.Shape(Integer.MAX_VALUE, Integer.MAX_VALUE,
            Integer.MAX_VALUE, Integer.MAX_VALUE));
        check(extreme >= 0, "Extreme shape distance overflowed");
    }

    private static void checkInvalidArguments() {
        expectIllegalArgument(() -> PaddingFit.target(new PaddingFit.Shape(1, 1, 2, 1), -1, 0, 1, new Random(1)));
        expectIllegalArgument(() -> PaddingFit.target(new PaddingFit.Shape(1, 1, 2, 1), 1, 0, 0, new Random(1)));
        expectIllegalArgument(() -> PaddingFit.target(new PaddingFit.Shape(1, 1, 2, 1), 1, 1, 1, new Random(1)));
    }

    private static List<PaddingFit.Shape> targets(PaddingFit.Shape peer, int peerCount, int count, long seed) {
        var result = new ArrayList<PaddingFit.Shape>(count);
        var random = new Random(seed);
        for (int ordinal = 0; ordinal < count; ordinal++)
            result.add(PaddingFit.target(peer, peerCount, ordinal, count, random));
        return result;
    }

    private static void expectIllegalArgument(Runnable operation) {
        try {
            operation.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected invalid shape target arguments to be rejected");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

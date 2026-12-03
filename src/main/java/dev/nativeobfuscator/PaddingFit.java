package dev.nativeobfuscator;

import java.util.Objects;
import java.util.Random;

/** Bounded target shapes for generated classes, calibrated from post-JNI peer measurements. */
final class PaddingFit {
    record Shape(int bytes, int fields, int methods, int natives) {}

    private static final int MIN_BYTES = 64;
    private static final int MAX_BYTES = 128 * 1024 * 1024;
    private static final int MIN_METHODS = 2;
    private static final int MAX_METHODS = 64;
    private static final int MAX_FIELDS = 64;
    private static final int MAX_NATIVES = MAX_METHODS - 1;
    private static final int DISTANCE_SCALE = 1_000;

    private PaddingFit() {}

    /**
     * Perturbs one observed class shape. A smaller peer pool gets wider variation so many generated
     * classes do not converge on the same shape. The same seed and call order produce the same list.
     */
    static Shape target(Shape peer, int peerCount, int ordinal, int count, Random random) {
        Objects.requireNonNull(peer, "peer");
        Objects.requireNonNull(random, "random");
        if (peerCount < 0) throw new IllegalArgumentException("peer count cannot be negative");
        if (count <= 0 || ordinal < 0 || ordinal >= count)
            throw new IllegalArgumentException("ordinal must be within a positive target count");

        int sparsity = peerCount <= 2 ? 3 : peerCount <= 8 ? 2 : 1;

        int natives = clamp(peer.natives, 1, MAX_NATIVES);
        int minimumMethods = Math.max(MIN_METHODS, natives + 1);
        int baseMethods = Math.max(minimumMethods, clamp(peer.methods, MIN_METHODS, MAX_METHODS));
        int methodRadius = sparsity;
        int methodDelta = ordinalOffset(methodRadius, ordinal, count) + jitter(random, Math.max(1, methodRadius / 2));
        int methods = clamp(baseMethods + methodDelta, minimumMethods, MAX_METHODS);

        int baseFields = clamp(peer.fields, 0, MAX_FIELDS);
        int fieldRadius = sparsity + 1;
        int fieldDelta = ordinalOffset(fieldRadius, ordinal, count) + jitter(random, Math.max(1, fieldRadius / 2));
        int fields = clamp(baseFields + fieldDelta, 0, MAX_FIELDS);

        int baseBytes = clamp(peer.bytes, MIN_BYTES, MAX_BYTES);
        int byteRadius = 10 + 4 * sparsity;
        int byteDelta = ordinalOffset(byteRadius, ordinal, count) + jitter(random, byteRadius / 2);
        long variedBytes = baseBytes + (long) baseBytes * byteDelta / 100;
        int bytes = (int) clamp(variedBytes, MIN_BYTES, MAX_BYTES);

        return new Shape(bytes, fields, methods, natives);
    }

    /**
     * Weighted relative error in per-thousand units. Normalizing each dimension prevents byte size
     * from drowning out method and field shape; size is weighted most, with native mix also retained.
     */
    static long distance(Shape target, Shape actual) {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(actual, "actual");
        return relativeDifference(target.bytes, actual.bytes) * 4
            + relativeDifference(target.methods, actual.methods) * 3
            + relativeDifference(target.fields, actual.fields) * 2
            + relativeDifference(target.natives, actual.natives) * 2;
    }

    private static long relativeDifference(int expected, int actual) {
        long expectedLong = expected;
        long actualLong = actual;
        long difference = Math.abs(expectedLong - actualLong);
        long scale = Math.max(1, Math.max(Math.abs(expectedLong), Math.abs(actualLong)));
        return difference * DISTANCE_SCALE / scale;
    }

    private static int ordinalOffset(int radius, int ordinal, int count) {
        if (count == 1) return 0;
        long centered = 2L * ordinal - (count - 1L);
        return (int) Math.round(centered * radius / (double) (count - 1));
    }

    private static int jitter(Random random, int radius) {
        return random.nextInt(radius * 2 + 1) - radius;
    }

    private static int clamp(int value, int minimum, int maximum) {
        return Math.max(minimum, Math.min(maximum, value));
    }

    private static long clamp(long value, long minimum, long maximum) {
        return Math.max(minimum, Math.min(maximum, value));
    }
}

import java.util.Arrays;
import java.util.Locale;
import java.util.function.IntSupplier;

final class AnalysisWorkload {
    private static final int BATCH = 32;

    static final class Kernel {
        private int state;

        int accumulate(int value) {
            state = state + value;
            return state;
        }

        static int arrayUpdate(int[] values, int index, int delta) {
            int next = values[index] + delta;
            values[index] = next;
            return next;
        }

        static int retainedWithMonitor(int[] values, int index) {
            synchronized (values) {
                try {
                    return values[index];
                } catch (ArrayIndexOutOfBoundsException error) {
                    return -1;
                }
            }
        }

        static int step(int value) {
            return value ^ 0x13271953;
        }

        static int mix(int value, int index) {
            return ((value ^ 0xa37d39b1) * 0x72b3f89d) + (index ^ 0x72a57b21);
        }

        static int batch(int value, int start, int count) {
            for (int offset = 0; offset < count; offset++) {
                int index = start + offset;
                value = ((value ^ 0xa37d39b1) * 0x72b3f89d) + (index ^ 0x72a57b21);
            }
            return value;
        }

        static int conditional(int value) {
            return value < 0 ? value ^ 0x97c364b1 : value + 0x29abf15d;
        }

        static int excluded(int value) {
            return value + 1;
        }
    }

    private static int stepTrial(int seed, int iterations) {
        int value = seed;
        for (int i = 0; i < iterations; i++) value = Kernel.step(value + i);
        return value;
    }

    private static int perCallTrial(int seed, int iterations) {
        int value = seed;
        for (int i = 0; i < iterations; i++) value = Kernel.mix(value, i);
        return value;
    }

    private static int batchedTrial(int seed, int iterations, int batchSize) {
        int value = seed;
        for (int i = 0; i < iterations; i += batchSize) value = Kernel.batch(value, i, batchSize);
        return value;
    }

    private static long digest(long previous, int result) {
        return (previous ^ Integer.toUnsignedLong(result)) * 0x100000001b3L;
    }

    private static void printDigest(String operation, long result) {
        System.out.printf(Locale.ROOT, "probe_%s 0 %016x%n", operation, result);
    }

    private static void probe(int seed) {
        int value = seed;
        int[] window = new int[16];
        Kernel accumulator = new Kernel();
        long step = 0, mix = 0, batch = 0, conditional = 0, accumulate = 0;
        long arrayUpdate = 0, monitorRead = 0, monitorException = 0, excluded = 0;
        for (int i = 0; i < 4_096; i++) {
            value = value * 1_664_525 + 1_013_904_223;
            int mixed = Kernel.mix(value, i);
            int count = i % BATCH + 1;
            int expectedBatch = mixed;
            for (int offset = 1; offset < count; offset++) {
                expectedBatch = Kernel.mix(expectedBatch, i + offset);
            }
            int actualBatch = Kernel.batch(value, i, count);
            if (expectedBatch != actualBatch) throw new AssertionError("batch recurrence differs from mix");
            int slot = i % window.length;
            int updated = Kernel.arrayUpdate(window, slot, mixed);
            if (updated != window[slot]) throw new AssertionError("array update differs from stored value");
            int accumulated = accumulator.accumulate(updated);
            if (accumulated != accumulator.state) throw new AssertionError("accumulation differs from stored state");

            step = digest(step, Kernel.step(value));
            mix = digest(mix, mixed);
            batch = digest(batch, actualBatch);
            conditional = digest(conditional, Kernel.conditional(value));
            accumulate = digest(accumulate, accumulated);
            arrayUpdate = digest(arrayUpdate, updated);
            monitorRead = digest(monitorRead, Kernel.retainedWithMonitor(window, slot));
            monitorException = digest(monitorException, Kernel.retainedWithMonitor(window, window.length));
            excluded = digest(excluded, Kernel.excluded(value));
        }
        printDigest("step", step);
        printDigest("mix", mix);
        printDigest("batch", batch);
        printDigest("conditional", conditional);
        printDigest("accumulate", accumulate);
        printDigest("array_update", arrayUpdate);
        printDigest("monitor_read", monitorRead);
        printDigest("monitor_exception", monitorException);
        printDigest("excluded", excluded);
    }

    private static void measure(String name, int warmups, int trials, IntSupplier workload) {
        int checksum = workload.getAsInt();
        for (int i = 1; i < warmups; i++) {
            if (workload.getAsInt() != checksum) throw new AssertionError("warmup result changed for " + name);
        }
        for (int i = 0; i < trials; i++) {
            long start = System.nanoTime();
            int result = workload.getAsInt();
            long elapsed = System.nanoTime() - start;
            if (result != checksum) throw new AssertionError("trial result changed for " + name);
            System.out.printf(Locale.ROOT, "%s %d %08x%n", name, elapsed, checksum);
        }
    }

    public static void main(String[] args) {
        String phase = args[0];
        int seed = Integer.parseUnsignedInt(args[1]);
        if (phase.equals("startup")) {
            long start = System.nanoTime();
            int result = Kernel.step(seed);
            long elapsed = System.nanoTime() - start;
            System.out.printf(Locale.ROOT, "startup %d %08x%n", elapsed, result);
            return;
        }
        if (phase.equals("probe")) {
            probe(seed);
            return;
        }
        if (!phase.equals("steady")) throw new IllegalArgumentException("unknown phase " + phase);
        int iterations = Integer.parseInt(args[2]);
        int warmups = Integer.parseInt(args[3]);
        int trials = Integer.parseInt(args[4]);
        int[] batchSizes = args.length == 5
            ? new int[] {BATCH}
            : Arrays.stream(args, 5, args.length).mapToInt(Integer::parseInt).toArray();
        if (iterations < 1 || warmups < 1 || trials < 1)
            throw new IllegalArgumentException("invalid measurement arguments");
        for (int batchSize : batchSizes) {
            if (batchSize < 1 || iterations % batchSize != 0)
                throw new IllegalArgumentException("iterations must be divisible by batch size " + batchSize);
        }
        measure("step", warmups, trials, () -> stepTrial(seed, iterations));
        measure("per_call", warmups, trials, () -> perCallTrial(seed, iterations));
        for (int batchSize : batchSizes) {
            measure("batched_" + batchSize, warmups, trials, () -> batchedTrial(seed, iterations, batchSize));
        }
    }
}

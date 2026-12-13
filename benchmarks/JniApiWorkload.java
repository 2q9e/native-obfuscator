import java.util.Locale;
import java.util.function.IntSupplier;

final class JniApiWorkload {
    static final class Kernel {
        static int permuteInt(int seed, int mask, int iterations) {
            int value = seed;
            for (int i = 0; i < iterations; i++) {
                int bits = Integer.compress(value, mask);
                value = Integer.expand(bits ^ i, mask) ^ (value * 1664525 + 1013904223);
            }
            return value;
        }

        static int permuteLong(long seed, long mask, int iterations) {
            long value = seed;
            for (int i = 0; i < iterations; i++) {
                long bits = Long.compress(value, mask);
                value = Long.expand(bits ^ i, mask) ^ (value * 6364136223846793005L + 1);
            }
            return (int) (value ^ (value >>> 32));
        }

        static int identity(int seed, int iterations, Object expected, Object second, Object third, boolean useExpected) {
            int value = seed;
            for (int i = 0; i < iterations; i++) {
                Object reference = (value & 0x10000) == 0 ? (useExpected ? expected : third) : second;
                value = value * 1664525 + (reference == expected ? 1013904223 : 12345);
            }
            return value;
        }
    }

    private static void measure(String name, int warmups, int trials, IntSupplier operation) {
        int expected = operation.getAsInt();
        for (int i = 1; i < warmups; i++) {
            if (operation.getAsInt() != expected) throw new AssertionError(name + " warmup");
        }
        for (int i = 0; i < trials; i++) {
            long started = System.nanoTime();
            int result = operation.getAsInt();
            long elapsed = System.nanoTime() - started;
            if (result != expected) throw new AssertionError(name + " trial");
            System.out.printf(Locale.ROOT, "%s %d %08x%n", name, elapsed, result);
        }
    }

    public static void main(String[] args) {
        int iterations = Integer.parseInt(args[0]);
        int warmups = Integer.parseInt(args[1]);
        int trials = Integer.parseInt(args[2]);
        int seed = Integer.parseUnsignedInt(args[3]);
        measure("int_sparse", warmups, trials, () -> Kernel.permuteInt(seed, 0x80002003, iterations));
        measure("int_dense", warmups, trials, () -> Kernel.permuteInt(seed, 0xffeeb7fd, iterations));
        measure("long_sparse", warmups, trials, () -> Kernel.permuteLong(seed, 0x8000200000000003L, iterations));
        measure("long_dense", warmups, trials, () -> Kernel.permuteLong(seed, 0xffeeb7fdfeeff7f7L, iterations));
        Object first = new String("identical contents");
        Object second = new String("identical contents");
        Object third = new Object();
        measure("same_handle", warmups, trials, () -> Kernel.identity(seed, iterations, first, second, third, true));
        measure("null_handle", warmups, trials, () -> Kernel.identity(seed, iterations, first, null, third, false));
        measure("distinct_handles", warmups, trials, () -> Kernel.identity(seed, iterations, first, second, third, false));
    }
}

import java.lang.reflect.Modifier;

public final class VmExceptionFixture {
    private static int finalizations;

    static int vmDistinct(int value, int divisor, int[] input) {
        try {
            return value / divisor + input[0];
        } catch (NullPointerException failure) {
            return -1;
        } catch (ArithmeticException failure) {
            return -2;
        } catch (RuntimeException failure) {
            return -3;
        }
    }

    static Throwable vmIdentity(RuntimeException marker, int branch) {
        try {
            if (branch == 0) throw marker;
            return null;
        } catch (IllegalArgumentException first) {
            return first;
        } catch (RuntimeException fallback) {
            return fallback;
        }
    }

    static void vmUncaught(RuntimeException marker) { throw marker; }

    static long vmNested(int[] input, long value, long divisor) {
        int addition = 0;
        try {
            try {
                return value % divisor + input[0];
            } catch (ArithmeticException failure) {
                addition = 10;
                throw failure;
            }
        } catch (RuntimeException failure) {
            return -20 + addition;
        } finally {
            finalizations++;
        }
    }

    private static Object produce(Object entry, RuntimeException failure, int index) {
        if ((index & 1) == 0) throw failure;
        return entry;
    }

    static Object vmOwnedLoop(Object[] entries, RuntimeException marker, int iterations) {
        Object fixed = entries[0], latest = null;
        for (int i = 0; i < iterations; i++) {
            try {
                latest = produce(entries[i & 1], marker, i);
            } catch (RuntimeException failure) {
                if (failure != marker) return failure;
                if (fixed != entries[0]) return null;
            }
        }
        return latest;
    }

    static int vmAllocation(int length) {
        try {
            return new int[length].length;
        } catch (NegativeArraySizeException failure) {
            return -1;
        }
    }

    public static void main(String[] args) {
        for (Class<?> fixture : new Class<?>[]{VmExceptionFixture.class, VmExceptionBytecode.class}) {
            for (var method : fixture.getDeclaredMethods())
                check(Modifier.isNative(method.getModifiers()) == (args.length > 0 && method.getName().startsWith("vm")));
        }
        var marker = new IllegalArgumentException("marker");
        var other = new IllegalStateException("other");
        int[] values = {7};
        int[] empty = {};
        Object[] entries = {new Object(), new Object()};
        for (int repeat = 0; repeat < 4; repeat++) {
            check(vmDistinct(2, 2, values) == 8);
            check(vmDistinct(2, 2, null) == -1);
            check(vmDistinct(2, 0, null) == -2);
            check(vmDistinct(2, 2, empty) == -3);
            check(vmIdentity(marker, 0) == marker);
            check(vmIdentity(other, 0) == other);
            check(vmIdentity(null, 0) instanceof NullPointerException);
            check(vmIdentity(other, 1) == null);
            try {
                vmUncaught(marker);
                throw new AssertionError();
            } catch (IllegalArgumentException failure) {
                check(failure == marker);
            }
            check(vmNested(values, 13, 4) == 8);
            check(vmNested(values, 13, 0) == -10);
            check(vmNested(null, 13, 4) == -20);
            check(finalizations == 3 * (repeat + 1));
            check(vmOwnedLoop(entries, marker, 24_000) == entries[1]);
            check(vmAllocation(-1) == -1 && vmAllocation(13) == 13);
            check(VmExceptionBytecode.vmBackward(marker, 24_000) == marker);
            check(VmExceptionBytecode.vmBackward(null, 8) instanceof NullPointerException);
            check(VmExceptionBytecode.vmPriority(marker) == 1);
        }
        System.out.println(finalizations);
    }

    private static void check(boolean success) {
        if (!success) throw new AssertionError();
    }
}

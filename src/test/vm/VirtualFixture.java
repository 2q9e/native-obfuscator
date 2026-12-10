import java.lang.reflect.Modifier;
import java.util.Random;
import java.util.function.IntBinaryOperator;

public final class VirtualFixture {
    static int kernel(int a, int b, int shift) {
        return -((a + b) * 0x76543210 ^ (a >> shift)) + (b >>> shift) - (a << shift)
            + (a & b) - (a | b);
    }

    static int vmDivide(int a, int b) { return a / b; }
    static int vmRemainder(int a, int b) { return a % b; }
    static int vmByte(int x) { return (byte) x; }
    static int vmChar(int x) { return (char) x; }
    static int vmShort(int x) { return (short) x; }

    static int vmIncrement(int x) {
        int local = x;
        int before = local++;
        local += 32767;
        int above = local;
        local -= 32768;
        return (before * 31 + above) * 31 + --local;
    }

    static int vmBranch(int x, int y) {
        if (x == 0) return y;
        if (x != y && x < y) return x - y;
        if (x > y) return x + y;
        return x <= 0 ? -1 : 1;
    }

    static int vmLoop(int x, int y) {
        int acc = x;
        int limit = y & 31;
        for (int i = 0; i < limit; i++) {
            if ((i & 1) == 0) acc = acc * 31 + i;
            else acc ^= y >> i;
        }
        return acc;
    }

    static int vmPair(int a, int b) { return a - b; }
    static int vmConstant() { return 0x719afa23; }

    static int vmDense(int x) {
        return switch (x) { case 0 -> 5; case 1 -> 7; case 2 -> 9; default -> -1; };
    }

    static int vmSparse(int x, int y) {
        int sum = switch (x) {
            case Integer.MIN_VALUE -> y;
            case -1024 -> y * 3;
            case 200_000 -> y ^ x;
            case Integer.MAX_VALUE -> y - x;
            default -> y + x;
        };
        return sum ^ x;
    }

    static long vmWide(long a, long b, int distance) {
        long product = a * 0x1234abcd98765432L;
        long shifted = (b >>> distance) ^ (product >> -distance) ^ (a << distance);
        return a < b ? shifted + (int)a : -(shifted - distance);
    }

    static long vmWideDivide(long a, long b) { return a / b; }
    static long vmWideRemainder(long a, long b) { return a % b; }
    static int unsupportedCall(int x) { return Math.abs(x); }

    public static void main(String[] args) {
        boolean expectedNative = args.length == 1;
        for (Class<?> owner : new Class<?>[]{VirtualFixture.class, StackFixture.class}) {
            for (var method : owner.getDeclaredMethods()) {
                String name = method.getName();
                boolean selected = name.equals("kernel") || name.startsWith("vm");
                require(Modifier.isNative(method.getModifiers()) == (selected && expectedNative), name);
            }
        }

        long checksum = 0;
        for (int value : new int[]{0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE})
            for (int shift = -33; shift <= 33; shift++)
                checksum = checksum * 31 + kernel(value, ~value, shift);
        var random = new Random(42);
        for (int i = 0; i < 40000; i++) {
            int x = random.nextInt(), y = random.nextInt(), z = random.nextInt();
            checksum = checksum * 31 + kernel(x, y, z);
            checksum = checksum * 31 + vmBranch(x, y);
            checksum = checksum * 31 + vmLoop(x, y);
        }
        int[] edges = {Integer.MIN_VALUE, Integer.MIN_VALUE + 1, -65537, -32769, -32768,
            -129, -128, -7, -3, -1, 0, 1, 3, 7, 127, 128, 255, 32767, 32768, 65535, 65536,
            Integer.MAX_VALUE - 1, Integer.MAX_VALUE};
        for (int a : edges) {
            checkNarrowingAndIncrement(a);
            for (int b : edges) {
                checkDivision(a, b);
                require(vmPair(a, b) == a - b, "fused local loads");
                checksum = checksum * 31 + vmBranch(a, b);
                checksum = checksum * 31 + vmLoop(a, b);
            }
        }
        for (int i = 0; i < 2048; i++) {
            int a = random.nextInt();
            checkNarrowingAndIncrement(a);
            checkDivision(a, random.nextInt());
        }

        for (int a : new int[]{Integer.MIN_VALUE, -1024, -1, 0, 1, 2, 3, 200_000, Integer.MAX_VALUE}) {
            checksum = checksum * 31 + vmDense(a);
            for (int b : edges) checksum = checksum * 31 + vmSparse(a, b);
        }
        for (int i = 0; i < 2048; i++) {
            long a = random.nextLong(), b = random.nextLong();
            int distance = random.nextInt();
            checksum = checksum * 31 + vmWide(a, b, distance);
            checkWideDivision(a, b);
        }
        for (long a : new long[]{Long.MIN_VALUE, Long.MAX_VALUE, 0, -1, 1})
            for (long b : new long[]{Long.MIN_VALUE, Long.MAX_VALUE, 0, -1, 1})
                checkWideDivision(a, b);
        System.out.println(checksum);

        long stackChecksum = 0;
        for (int i = 0; i < 256; i++) {
            int a = random.nextInt(), b = random.nextInt(), c = random.nextInt(), d = random.nextInt();
            stackChecksum = stackChecksum * 31 + StackFixture.vmNop(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmPop(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmPop2(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmSwap(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDup(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDupX1(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDupX2(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDup2(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDup2X1(a, b, c, d);
            stackChecksum = stackChecksum * 31 + StackFixture.vmDup2X2(a, b, c, d);
        }
        System.out.println(stackChecksum);
        checkConcurrentCalls();
    }

    private static void checkConcurrentCalls() {
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(4)) {
            var tasks = new java.util.ArrayList<java.util.concurrent.Callable<Boolean>>();
            for (int partition = 0; partition < 4; partition++) {
                int first = partition * 500;
                tasks.add(() -> {
                    for (int value = first; value < first + 500; value++) {
                        require(vmConstant() == 0x719afa23, "zero-argument VM result");
                        require(vmPair(value, -value) == value * 2, "parallel VM result");
                        checkDivision(value, 1 + value % 7);
                    }
                    return true;
                });
            }
            for (var result : pool.invokeAll(tasks)) require(result.get(), "parallel VM result");
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new AssertionError("parallel VM fixture interrupted", failure);
        } catch (java.util.concurrent.ExecutionException failure) {
            throw new AssertionError("parallel VM fixture failed", failure.getCause());
        }
    }

    private static void checkWideDivision(long a, long b) {
        if (b != 0) {
            require(vmWideDivide(a, b) == a / b, "ldiv");
            require(vmWideRemainder(a, b) == a % b, "lrem");
        } else {
            for (var op : new java.util.function.LongBinaryOperator[]{
                    VirtualFixture::vmWideDivide, VirtualFixture::vmWideRemainder}) {
                try {
                    op.applyAsLong(a, 0);
                    throw new AssertionError("missing ArithmeticException");
                } catch (ArithmeticException expected) {
                    require("/ by zero".equals(expected.getMessage()), "long zero-divisor message");
                }
            }
        }
    }

    private static void checkNarrowingAndIncrement(int a) {
        require(vmByte(a) == (byte) a, "i2b " + a);
        require(vmChar(a) == (char) a, "i2c " + a);
        require(vmShort(a) == (short) a, "i2s " + a);
        require(vmIncrement(a) == (a * 31 + (a + 32768)) * 31 + (a - 1), "iinc " + a);
    }

    private static void checkDivision(int a, int b) {
        if (b == 0) {
            checkZeroDivisor(VirtualFixture::vmDivide, a);
            checkZeroDivisor(VirtualFixture::vmRemainder, a);
        } else {
            require(vmDivide(a, b) == a / b, "idiv " + a + " " + b);
            require(vmRemainder(a, b) == a % b, "irem " + a + " " + b);
        }
    }

    private static void checkZeroDivisor(IntBinaryOperator op, int a) {
        try {
            op.applyAsInt(a, 0);
        } catch (ArithmeticException expected) {
            require("/ by zero".equals(expected.getMessage()), "zero-divisor message");
            return;
        }
        throw new AssertionError("missing ArithmeticException");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

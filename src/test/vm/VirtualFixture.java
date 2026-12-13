import java.lang.reflect.Modifier;
import java.util.Random;
import java.util.function.IntBinaryOperator;

public final class VirtualFixture {
    private static int memberCount;
    private static long memberValue;
    private static byte memberByte;
    private static volatile int volatileField;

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
    static int vmStoreResult(int a, int b) {
        int result = a - b;
        return result;
    }
    static int vmDeferredLoad(int a, int b, int shift) { return a ^ (b >>> shift); }
    static int vmLoadBeforeIncrement(int a) { return a ^ ++a; }
    static int vmLoadBeforeBranch(int a, int b) { return a ^ (b != 0 ? b >>> 7 : a + 1); }
    static int vmSubtractLiteral(int a) { return a - -128; }
    static int vmBranchOperand(int a, int b) { return a - (b == 0 ? a : 33); }
    static long vmShiftLiteral(long a) { return (a >>> -1) ^ (a << 64); }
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
    long vmInstance(int shift, long value) { return (value << shift) + shift; }
    synchronized int vmSynchronized(int value) { return value * 19; }
    static synchronized void vmVoid(int divisor) { int observed = 24 / divisor; }
    static int unsupportedCall(int x) { return new StringBuilder(x & 15).append(x).length(); }
    static int unsupportedVolatile() { return volatileField; }

    private static long vmMemberNumericContributions(long value, float dividend, double divisor, int offset) {
        return value + (long)(dividend / divisor) + 12 / offset;
    }

    private static void updateMemberCount() { memberCount++; }

    static long vmStateful(long value, float dividend, double divisor, int offset) {
        updateMemberCount();
        memberByte = (byte) offset;
        long adjusted = vmMemberNumericContributions(value, dividend, divisor, offset);
        memberValue = adjusted * 3 + vmPair(memberCount, 0);
        return memberValue + memberByte;
    }

    long vmInstanceState(int increment) {
        memberValue += increment;
        return memberValue;
    }

    public static void main(String[] args) {
        boolean expectedNative = args.length == 1;
        for (Class<?> owner : new Class<?>[]{VirtualFixture.class, StackFixture.class}) {
            for (var method : owner.getDeclaredMethods()) {
                String name = method.getName();
                boolean selected = name.equals("kernel") || name.startsWith("vm") && !name.equals("vmMemberNumericContributions");
                require(Modifier.isNative(method.getModifiers()) == (selected && expectedNative), name);
                if (name.equals("vmSynchronized") || name.equals("vmVoid")) {
                    require(Modifier.isSynchronized(method.getModifiers()), name + " monitor modifier");
                }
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
            require(vmLoadBeforeIncrement(a) == (a ^ (a + 1)), "load before local overwrite");
            require(vmSubtractLiteral(a) == a + 128, "signed immediate subtraction");
            StackFixture.vmExtraVoid(a);
            for (int b : edges) {
                checkDivision(a, b);
                require(vmPair(a, b) == a - b, "fused local loads");
                require(vmStoreResult(a, b) == a - b, "fused local result store");
                require(vmDeferredLoad(a, b, a) == (a ^ (b >>> a)), "deferred local load");
                require(vmLoadBeforeBranch(a, b) == (a ^ (b != 0 ? b >>> 7 : a + 1)), "load before branch");
                require(vmBranchOperand(a, b) == (b == 0 ? 0 : a - 33), "branch target at immediate consumer");
                require(StackFixture.vmExtraInt(a, b) == b, "int return with extra stack value");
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
            require(vmShiftLiteral(a) == ((a >>> 63) ^ a), "long immediate shift distances");
            require(StackFixture.vmExtraLong(a, b) == a, "long return with extra stack value");
            checksum = checksum * 31 + vmWide(a, b, distance);
            checkWideDivision(a, b);
        }
        for (long a : new long[]{Long.MIN_VALUE, Long.MAX_VALUE, 0, -1, 1})
            for (long b : new long[]{Long.MIN_VALUE, Long.MAX_VALUE, 0, -1, 1})
                checkWideDivision(a, b);
        System.out.println(checksum);

        long stackChecksum = 0;
        var receiver = new VirtualFixture();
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
            long wide = random.nextLong();
            double fraction = random.nextDouble(-100_000, 100_000);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWidePop2(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDupX2(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDup2(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDup2X1(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDup2X2Bottom(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDup2X2Top(wide, fraction, a, b);
            stackChecksum = stackChecksum * 31 + StackFixture.vmWideDup2X2Both(wide, fraction, a, b);
            require(receiver.vmInstance(a, wide) == (wide << a) + a, "instance argument slots");
            require(receiver.vmSynchronized(b) == b * 19, "synchronized instance result");
            vmVoid(i + 1);
        }
        try {
            vmVoid(0);
            throw new AssertionError("missing void ArithmeticException");
        } catch (ArithmeticException expected) {
            require("/ by zero".equals(expected.getMessage()), "void zero-divisor message");
        }
        checkVmMembers();
        System.out.println(stackChecksum);
        checkConcurrentCalls();
    }

    private static void checkVmMembers() {
        var receiver = new VirtualFixture();
        for (int i = 1; i <= 20; i++) {
            long input = Long.MIN_VALUE + 793L * i;
            int offset = i + 253;
            long result = vmStateful(input, 63.25f, 3.5, offset);
            long expected = (input + 18) * 3 + i;
            require(result == expected + (byte) offset, "VM stateful field and call ABI");
            require(receiver.vmInstanceState(-57) == expected - 57, "VM instance static field access");
        }
        long previous = memberValue;
        try {
            vmStateful(10, 1.0f, 1.0, 0);
            throw new AssertionError("missing VM callback exception");
        } catch (ArithmeticException expected) {
            require(memberCount == 21 && memberByte == 0 && memberValue == previous, "VM callback exception ordering");
        }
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
                        vmVoid(value + 1);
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

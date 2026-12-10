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

    static int branch(int x) { return x < 0 ? 1 : -2; }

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
        for (int i = 0; i < 40000; i++)
            checksum = checksum * 31 + kernel(random.nextInt(), random.nextInt(), random.nextInt());
        System.out.println(checksum);

        int[] edges = {Integer.MIN_VALUE, Integer.MIN_VALUE + 1, -65537, -32769, -32768,
            -129, -128, -7, -3, -1, 0, 1, 3, 7, 127, 128, 255, 32767, 32768, 65535, 65536,
            Integer.MAX_VALUE - 1, Integer.MAX_VALUE};
        for (int a : edges) {
            checkNarrowingAndIncrement(a);
            for (int b : edges) checkDivision(a, b);
        }
        for (int i = 0; i < 2048; i++) {
            int a = random.nextInt();
            checkNarrowingAndIncrement(a);
            checkDivision(a, random.nextInt());
        }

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

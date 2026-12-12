import java.lang.reflect.Modifier;
import java.util.Date;
import java.util.concurrent.atomic.AtomicBoolean;

public final class VmArrayFixture {
    static boolean vmBoolean(boolean[] values, int index, int value) {
        boolean previous = values[index];
        values[index] = (value & 1) != 0;
        return previous;
    }

    static int vmByte(byte[] values, int index, int value) {
        int previous = values[index];
        values[index] = (byte)value;
        return previous;
    }

    static int vmChar(char[] values, int index, int value) {
        int previous = values[index];
        values[index] = (char)value;
        return previous;
    }

    static int vmShort(short[] values, int index, int value) {
        int previous = values[index];
        values[index] = (short)value;
        return previous;
    }

    static int vmInt(int[] values, int index, int value) {
        int previous = values[index]++;
        values[index] ^= value;
        return previous;
    }

    static long vmLong(long[] values, int index, long value) {
        long previous = values[index]++;
        values[index] ^= value;
        return previous;
    }

    static float vmFloat(float[] values, int index, float value) {
        float previous = values[index];
        values[index] = value;
        return previous;
    }

    static double vmDouble(double[] values, int index, double value) {
        double previous = values[index];
        values[index] = value;
        return previous;
    }

    static void vmStoreOrder(int[] values, int index, int value) {
        values[0] = value;
        values[index] = value + 1;
    }

    static int vmLoop(int[] left, int[] right, int side) {
        int[] values = side < 0 ? null : side == 0 ? left : right;
        int total = 0;
        for (int i = 0; i < values.length; i++) total = 31 * total + values[i];
        return total;
    }

    static boolean vmSame(int[] left, int[] right) { return left == right; }
    static boolean vmPresent(int[] values) { return values != null; }

    static int vmOnlyNull(int index) {
        int[] values = null;
        return values[index];
    }

    int vmInstance(int[] values, int index) { return values[index]; }

    static Object vmBorrowed(Object left, Object right) { return left == null ? right : left; }

    VmArrayFixture vmReceiver() { return this; }

    static String vmString(String[] values, int index) { return values[index]; }

    static Object vmJoinedArray(String[] left, Object[] right, int select) {
        Object[] choice = select == 0 ? left : right;
        return choice[choice.length - 1];
    }

    static long vmNested(long[][] values, int row, int index, long replacement) {
        long[] selected = values[row];
        long previous = selected[index];
        selected[index] = replacement;
        return previous;
    }

    static void vmObjectStore(Object[] values, int index, Object entry) { values[index] = entry; }

    static void vmNestedStore(int[][] values, int index, int[] entry) { values[index] = entry; }

    static int vmAllocationLength(int length) {
        return new boolean[length].length + new byte[length].length + new char[length].length
            + new short[length].length + new int[length].length + new long[length].length
            + new float[length].length + new double[length].length;
    }

    static long[] vmAllocationResult(int length, long initial) {
        long[] result = new long[length];
        if (length > 0) result[length - 1] = initial;
        return result;
    }

    static Object vmOwnedLoop(Object[] values, int iterations) {
        Object marker = values[0], alias = marker, latest = null;
        for (int i = 0; i < iterations; i++) {
            Object value = values[i & 1];
            if ((i & 3) == 1) latest = value;
            if (alias != values[0]) return null;
        }
        return latest == marker ? alias : latest;
    }

    static int vmAllocationLoop(int iterations) {
        int[] carried = new int[1];
        carried[0] = 7;
        int sum = 0;
        for (int i = 0; i < iterations; i++) {
            int[] next = new int[1];
            next[0] = i ^ 21;
            sum += carried[0] + next[0];
            carried = next;
        }
        return sum;
    }

    private Object passReference(Object entry) { return entry; }

    Object vmMixedLoop(Object[] entries, int iterations) {
        Object marker = passReference(entries[0]), current = null;
        for (int i = 0; i < iterations; i++) {
            current = passReference(entries[i & 1]);
            if (entries[0] != marker) return null;
        }
        return current;
    }

    static Object vmConstructValue(long timestamp, int date) {
        if (date != 0) return new Date(timestamp);
        return new Object();
    }

    static String vmConstructString(char[] text, int offset, int length) {
        try {
            return new String(text, offset, length);
        } catch (IndexOutOfBoundsException failure) {
            return null;
        }
    }

    static Object unsupportedObjectAllocation(int capacity) { return new StringBuilder(capacity < 0 ? 0 : capacity); }
    static Object vmConstructNarrow() { return new AtomicBoolean(true); }

    static int unsupportedMonitor(Object lock) {
        synchronized (lock) {
            return 1;
        }
    }

    public static void main(String[] args) {
        boolean nativeMethods = args.length != 0;
        for (var method : VmArrayFixture.class.getDeclaredMethods())
            check(Modifier.isNative(method.getModifiers()) == (nativeMethods && method.getName().startsWith("vm")));

        int[] ints = {-1, Integer.MAX_VALUE};
        long[] longs = {-1, Long.MAX_VALUE};
        byte[] bytes = {(byte)0x80};
        short[] shorts = {(short)0x8000};
        char[] chars = {(char)0xffff};
        boolean[] booleans = {true};
        float[] floats = {-0.0f};
        double[] doubles = {-0.0d};
        var fixture = new VmArrayFixture();
        float floatPayload = Float.intBitsToFloat(0x7fc12345);
        double doublePayload = Double.longBitsToDouble(0x7ff123456789abcdL | (1L << 51));

        long checksum = 0;
        for (int repeat = 0; repeat < 64; repeat++) {
            check(vmBoolean(booleans, 0, 2));
            check(!vmBoolean(booleans, 0, -1));
            check(vmByte(bytes, 0, 0x1ff) == -128);
            check(vmByte(bytes, 0, 0x180) == -1);
            check(vmShort(shorts, 0, 0x1ffff) == -32768);
            check(vmShort(shorts, 0, 0x18000) == -1);
            check(vmChar(chars, 0, 0x12345) == 0xffff);
            check(vmChar(chars, 0, -1) == 0x2345);
            check(Float.floatToRawIntBits(vmFloat(floats, 0, floatPayload)) == Integer.MIN_VALUE);
            check(Float.floatToRawIntBits(vmFloat(floats, 0, -0.0f)) == Float.floatToRawIntBits(floatPayload));
            check(Double.doubleToRawLongBits(vmDouble(doubles, 0, doublePayload)) == Long.MIN_VALUE);
            check(Double.doubleToRawLongBits(vmDouble(doubles, 0, -0.0d)) == Double.doubleToRawLongBits(doublePayload));
            check(vmSame(ints, ints) && vmSame(null, null) && !vmSame(ints, ints.clone()) && !vmSame(ints, null));
            check(vmPresent(ints) && !vmPresent(null));
            check(vmLoop(ints, null, 0) == 31 * ints[0] + ints[1]);
            check(vmLoop(null, new int[0], 1) == 0);
            check(fixture.vmInstance(ints, 0) == ints[0]);

            int before = ints[repeat % 2];
            check(vmInt(ints, repeat % 2, repeat) == before);
            check(ints[repeat % 2] == ((before + 1) ^ repeat));
            long wideBefore = longs[repeat % 2];
            check(vmLong(longs, repeat % 2, repeat) == wideBefore);
            check(longs[repeat % 2] == ((wideBefore + 1) ^ repeat));
            checksum = 31 * checksum + ints[repeat % 2] + longs[repeat % 2];
        }
        for (int index : new int[]{Integer.MIN_VALUE, -1, 2, Integer.MAX_VALUE}) {
            expect(NullPointerException.class, () -> vmInt(null, index, 48));
            expect(NullPointerException.class, () -> vmStoreOrder(null, index, 23));
            expect(NullPointerException.class, () -> vmLoop(ints, ints, -1));
            expect(NullPointerException.class, () -> vmOnlyNull(index));
            expect(ArrayIndexOutOfBoundsException.class, () -> vmInt(ints, index, 48));
            expect(ArrayIndexOutOfBoundsException.class, () -> vmStoreOrder(ints, index, 23));
            check(ints[0] == 23);
        }
        checkReferenceOperations(fixture);
        checkConstructors();
        System.out.println(checksum);
    }

    private static void checkReferenceOperations(VmArrayFixture fixture) {
        String marker = new String("marker");
        Object other = new Object();
        String[] words = {marker, null};
        Object[] values = {marker, other};
        long[][] matrix = {{7}, null};
        int[][] nested = {null};
        int[] inserted = {12};
        int iterations = 24_000;
        int expected = 7;
        for (int i = 0; i < iterations; i++) expected += (i ^ 21) * (i == iterations - 1 ? 1 : 2);

        for (int repeat = 0; repeat < 4; repeat++) {
            check(vmBorrowed(marker, other) == marker && vmBorrowed(null, other) == other);
            check(fixture.vmReceiver() == fixture);
            check(vmString(words, 0) == marker && vmString(words, 1) == null);
            check(vmJoinedArray(words, values, 0) == null && vmJoinedArray(words, values, 1) == other);
            check(vmNested(matrix, 0, 0, 1234567890123L) == 7L);
            check(vmNested(matrix, 0, 0, 7L) == 1234567890123L);
            expect(NullPointerException.class, () -> vmNested(matrix, 1, -1, 1L));
            expect(ArrayIndexOutOfBoundsException.class, () -> vmNested(matrix, 2, -1, 1L));
            vmObjectStore(words, 1, marker);
            check(words[1] == marker);
            expect(NullPointerException.class, () -> vmObjectStore(null, -1, other));
            expect(ArrayIndexOutOfBoundsException.class, () -> vmObjectStore(words, -1, other));
            expect(ArrayStoreException.class, () -> vmObjectStore(words, 1, other));
            check(words[1] == marker);
            vmObjectStore(words, 1, null);
            vmNestedStore(nested, 0, inserted);
            check(nested[0] == inserted);
            vmNestedStore(nested, 0, null);
            check(nested[0] == null);
            check(vmAllocationLength(0) == 0 && vmAllocationLength(3) == 24);
            expect(NegativeArraySizeException.class, () -> vmAllocationLength(-1));
            long[] allocated = vmAllocationResult(3, Long.MIN_VALUE);
            check(allocated[0] == 0 && allocated[1] == 0 && allocated[2] == Long.MIN_VALUE);
            check(vmAllocationResult(0, 1L).length == 0);
            check(vmOwnedLoop(values, iterations) == other && vmOwnedLoop(values, 0) == null);
            check(vmAllocationLoop(iterations) == expected);
            check(fixture.vmMixedLoop(values, iterations) == other && fixture.vmMixedLoop(values, 0) == null);
        }
    }

    private static void checkConstructors() {
        for (long timestamp : new long[]{Long.MIN_VALUE, -1, 0, Long.MAX_VALUE}) {
            var date = (Date) vmConstructValue(timestamp, 1);
            check(date.getTime() == timestamp && date != vmConstructValue(timestamp, -1));
        }
        Object plain = vmConstructValue(0, 0);
        check(plain.getClass() == Object.class && plain != vmConstructValue(0, 0));
        check(((AtomicBoolean) vmConstructNarrow()).get());

        char[] text = {'a', 'b', 'c'};
        String substring = vmConstructString(text, 1, 2);
        check("bc".equals(substring) && substring != vmConstructString(text, 1, 2));
        check(vmConstructString(text, -1, 2) == null);
        expect(NullPointerException.class, () -> vmConstructString(null, 0, 1));
    }

    private static void expect(Class<? extends RuntimeException> type, Runnable body) {
        try {
            body.run();
            throw new AssertionError("missing " + type);
        } catch (RuntimeException exception) {
            if (exception.getClass() != type) throw exception;
        }
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}

import java.util.Random;

public final class NumericFixture {
    private static final float[] FLOAT_EDGES = {
        0.0f, -0.0f, Float.MIN_VALUE, -Float.MIN_VALUE, Float.MIN_NORMAL, Float.MAX_VALUE,
        -Float.MAX_VALUE, 0x1p31f, -0x1p31f, 0x1p63f, -0x1p63f, Float.POSITIVE_INFINITY,
        Float.NEGATIVE_INFINITY, Float.NaN, Float.intBitsToFloat(0x7f80_0001), Float.intBitsToFloat(0xffc0_0007)
    };
    private static final double[] DOUBLE_EDGES = {
        0.0, -0.0, Double.MIN_VALUE, -Double.MIN_VALUE, Double.MIN_NORMAL, Double.MAX_VALUE,
        -Double.MAX_VALUE, Math.nextDown(0x1p31), 0x1p31, -0x1p31, Math.nextDown(0x1p63), 0x1p63,
        -0x1p63, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.NaN,
        Double.longBitsToDouble(0x7ff0_0000_0000_0001L), Double.longBitsToDouble(0xfff8_0000_0000_0007L)
    };

    static float vmFloatArithmetic(float left, float right, int operation) {
        float result;
        switch (operation) {
            case 0 -> result = left + right;
            case 1 -> result = left - right;
            case 2 -> result = left * right;
            case 3 -> result = left / right;
            case 4 -> result = left % right;
            case 5 -> result = -left;
            case 6 -> result = -0.0f;
            case 7 -> result = 1.0f;
            default -> result = left * 1.25f + right;
        }
        return result;
    }

    static double vmDoubleArithmetic(double left, double right, int operation) {
        double result;
        switch (operation) {
            case 0 -> result = left + right;
            case 1 -> result = left - right;
            case 2 -> result = left * right;
            case 3 -> result = left / right;
            case 4 -> result = left % right;
            case 5 -> result = -left;
            case 6 -> result = -0.0;
            case 7 -> result = 1.0;
            default -> result = left * 1.25 + right;
        }
        return result;
    }

    static int vmFloatOrder(float left, float right) {
        if (left < right) return -1;
        if (left > right) return 1;
        if (left == right) return 0;
        return 2;
    }

    static int vmDoubleOrder(double left, double right) {
        if (left < right) return -1;
        if (left > right) return 1;
        if (left == right) return 0;
        return 2;
    }

    static float vmIntToFloat(int value) { return value; }
    static double vmIntToDouble(int value) { return value; }
    static float vmLongToFloat(long value) { return value; }
    static double vmLongToDouble(long value) { return value; }
    static int vmFloatToInt(float value) { return (int) value; }
    static long vmFloatToLong(float value) { return (long) value; }
    static int vmDoubleToInt(double value) { return (int) value; }
    static long vmDoubleToLong(double value) { return (long) value; }
    static double vmFloatToDouble(float value) { return value; }
    static float vmDoubleToFloat(double value) { return (float) value; }

    static int vmInternalFloat(int value) {
        float rounded = (float) value + 0.5f;
        return (int) rounded;
    }

    static long vmInternalDouble(long value) {
        double rounded = (double) value * 0.5;
        return (long) rounded;
    }

    static void verify() {
        for (float left : FLOAT_EDGES) for (float right : FLOAT_EDGES) check(left, right);
        for (double left : DOUBLE_EDGES) for (double right : DOUBLE_EDGES) check(left, right);
        for (int value : new int[] {Integer.MIN_VALUE, Integer.MAX_VALUE, -16_777_217, 16_777_217, -1, 0, 1})
            checkIntegerConversion(value);
        for (long value : new long[] {Long.MIN_VALUE, Long.MAX_VALUE, -9_007_199_254_740_993L, 9_007_199_254_740_993L, -1, 0, 1})
            checkIntegerConversion(value);
        var random = new Random(0x2e9b36a5);
        for (int i = 0; i < 4_096; i++) {
            check(Float.intBitsToFloat(random.nextInt()), Float.intBitsToFloat(random.nextInt()));
            check(Double.longBitsToDouble(random.nextLong()), Double.longBitsToDouble(random.nextLong()));
            checkIntegerConversion(random.nextInt());
            checkIntegerConversion(random.nextLong());
        }
    }

    public static void main(String[] arguments) {
        verify();
        System.out.println("numeric VM fixture passed");
    }

    private static void check(float left, float right) {
        float[] expected = {left + right, left - right, left * right, left / right, left % right,
            -left, -0.0f, 1.0f, left * 1.25f + right};
        for (int i = 0; i < expected.length; i++)
            require(Float.floatToIntBits(vmFloatArithmetic(left, right, i)) == Float.floatToIntBits(expected[i]),
                "float arithmetic", i);
        require(vmFloatOrder(left, right) == order(left, right), "float order", 0);
        require(vmFloatToInt(left) == (int) left && vmFloatToLong(left) == (long) left, "float to integer", 0);
        require(Double.doubleToLongBits(vmFloatToDouble(left)) == Double.doubleToLongBits(left), "float to double", 0);
    }

    private static void check(double left, double right) {
        double[] expected = {left + right, left - right, left * right, left / right, left % right,
            -left, -0.0, 1.0, left * 1.25 + right};
        for (int i = 0; i < expected.length; i++)
            require(Double.doubleToLongBits(vmDoubleArithmetic(left, right, i)) == Double.doubleToLongBits(expected[i]),
                "double arithmetic", i);
        require(vmDoubleOrder(left, right) == order(left, right), "double order", 0);
        require(vmDoubleToInt(left) == (int) left && vmDoubleToLong(left) == (long) left, "double to integer", 0);
        require(Float.floatToIntBits(vmDoubleToFloat(left)) == Float.floatToIntBits((float) left), "double to float", 0);
    }

    private static int order(double left, double right) {
        return left < right ? -1 : left > right ? 1 : left == right ? 0 : 2;
    }

    private static void checkIntegerConversion(int value) {
        require(Float.floatToIntBits(vmIntToFloat(value)) == Float.floatToIntBits(value), "int to float", 0);
        require(Double.doubleToLongBits(vmIntToDouble(value)) == Double.doubleToLongBits(value), "int to double", 0);
        require(vmInternalFloat(value) == (int)((float) value + 0.5f), "internal float", 0);
        require(StackFixture.vmRawReturnZ(value) == ((value & 1) != 0), "boolean return", 0);
        require(StackFixture.vmRawReturnB(value) == (byte) value, "byte return", 0);
        require(StackFixture.vmRawReturnC(value) == (char) value, "char return", 0);
        require(StackFixture.vmRawReturnS(value) == (short) value, "short return", 0);
    }

    private static void checkIntegerConversion(long value) {
        require(Float.floatToIntBits(vmLongToFloat(value)) == Float.floatToIntBits(value), "long to float", 0);
        require(Double.doubleToLongBits(vmLongToDouble(value)) == Double.doubleToLongBits(value), "long to double", 0);
        require(vmInternalDouble(value) == (long)((double) value * 0.5), "internal double", 0);
    }

    private static void require(boolean result, String operation, int variant) {
        if (!result) throw new AssertionError(operation + " (" + variant + ")");
    }
}

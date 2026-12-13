import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Random;

public final class IntrinsicFixture {
    private static final long MULTIPLIER = 0x9e3779b97f4a7c15L;

    public static void main(String[] args) throws Exception {
        boolean nativeExpected = args.length != 0 && args[0].equals("native");
        for (var method : IntrinsicFixture.class.getDeclaredMethods()) {
            if (method.getName().startsWith("probe") && Modifier.isNative(method.getModifiers()) != nativeExpected)
                throw new AssertionError("Unexpected translation status for " + method.getName());
        }
        int[] ints = new int[128];
        long[] longs = new long[128];
        int[] floatBits = new int[128];
        long[] doubleBits = new long[128];
        var random = new Random(2490367);
        for (int i = 0; i < ints.length; i++) {
            ints[i] = random.nextInt();
            longs[i] = random.nextLong();
            floatBits[i] = random.nextInt();
            doubleBits[i] = random.nextLong();
        }
        // A successful call links each division site before its zero-divisor case on the next iteration.
        int[] intEdges = {1, 0, -1, 2, -2, 3, -3, 17, -23, Integer.MAX_VALUE, Integer.MIN_VALUE};
        long[] longEdges = {1L, 0L, -1L, 2L, -2L, 3L, -3L, 17L, -23L, Long.MAX_VALUE, Long.MIN_VALUE,
            1L << 40, -(1L << 40), Integer.MIN_VALUE - 1L, Integer.MIN_VALUE, Integer.MAX_VALUE, Integer.MAX_VALUE + 1L,
            0xffffffffL, 1L << 32, 0xffffffff00000000L, 0x00000001ffffffffL};
        int[] floatEdges = {0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00800000, 0x3f800000,
            0xbf800000, 0x7f7fffff, 0xff7fffff, 0x7f800000, 0xff800000, 0x7fc01234, 0xffc00018, 0x7f801234, 0xff801234};
        long[] doubleEdges = {0L, 0x8000000000000000L, 1L, 0x8000000000000001L, 0x000fffffffffffffL,
            0x0010000000000000L, 0x3ff0000000000000L, 0xbff0000000000000L, 0x7fefffffffffffffL,
            0xffefffffffffffffL, 0x7ff0000000000000L, 0xfff0000000000000L, 0x7ff8000000001234L,
            0xfff8000000000018L, 0x7ff0000000001234L, 0xfff0000000001234L};
        System.arraycopy(intEdges, 0, ints, 0, intEdges.length);
        System.arraycopy(longEdges, 0, longs, 0, longEdges.length);
        System.arraycopy(floatEdges, 0, floatBits, 0, floatEdges.length);
        System.arraycopy(doubleEdges, 0, doubleBits, 0, doubleEdges.length);
        if (args.length != 0 && args[args.length - 1].equals("ordered")) {
            // The Java API leaves several NaN payload choices unspecified, and
            // HotSpot can make a different choice once it compiles this loop.
            for (int i = 0; i < floatBits.length; i++) {
                if ((floatBits[i] & 0x7fffffff) > 0x7f800000) floatBits[i] &= 0xff800000;
                if ((doubleBits[i] & 0x7fffffffffffffffL) > 0x7ff0000000000000L)
                    doubleBits[i] &= 0xfff0000000000000L;
            }
        }
        System.out.println(probeInt(ints));
        System.out.println(probeLong(longs));
        System.out.println(probeCheckedInt(ints));
        System.out.println(probeCheckedLong(longs));
        System.out.println(probeDivideInt(ints));
        System.out.println(probeDivideLong(longs));
        System.out.println(probeDivideMixed(longs, ints));
        System.out.println(probeProducts(ints, longs));
        int[] intMasks = Arrays.copyOf(ints, ints.length + 2 * Integer.SIZE + 2);
        long[] longMasks = Arrays.copyOf(longs, longs.length + 2 * Long.SIZE + 2);
        for (int bit = 0; bit < Integer.SIZE; bit++) {
            intMasks[ints.length + 2 * bit] = 1 << bit;
            intMasks[ints.length + 2 * bit + 1] = ~(1 << bit);
        }
        for (int bit = 0; bit < Long.SIZE; bit++) {
            longMasks[longs.length + 2 * bit] = 1L << bit;
            longMasks[longs.length + 2 * bit + 1] = ~(1L << bit);
        }
        intMasks[intMasks.length - 2] = 0x55555555;
        intMasks[intMasks.length - 1] = 0xaaaaaaaa;
        longMasks[longMasks.length - 2] = 0x5555555555555555L;
        longMasks[longMasks.length - 1] = 0xaaaaaaaaaaaaaaaaL;
        System.out.println(probePermuteInt(ints, intMasks));
        System.out.println(probePermuteLong(longs, longMasks));
        Object first = new Object();
        Object second = new Object();
        Object[] references = {first, second, null, first};
        System.out.println(probeReferenceIdentity(first, second, references, 2048));
        System.out.println(probeReferenceIdentity(null, first, references, 2048));
        System.out.println(probeFloat(floatBits));
        System.out.println(probeDouble(doubleBits));
    }

    static long probeInt(int[] inputs) {
        long hash = 1;
        for (int a : inputs) {
            for (int b : inputs) {
                int c = ~b;
                hash = hash * MULTIPLIER + Integer.min(a, b);
                hash = hash * MULTIPLIER + Integer.max(a, b);
                hash = hash * MULTIPLIER + Integer.sum(a, b);
                hash = hash * MULTIPLIER + Integer.compare(a, b);
                hash = hash * MULTIPLIER + Integer.compareUnsigned(a, b);
                hash = hash * MULTIPLIER + Integer.signum(a);
                hash = hash * MULTIPLIER + Integer.highestOneBit(a);
                hash = hash * MULTIPLIER + Integer.lowestOneBit(a);
                hash = hash * MULTIPLIER + Math.min(a, b);
                hash = hash * MULTIPLIER + StrictMath.max(a, b);
                hash = hash * MULTIPLIER + Math.abs(a);
                hash = hash * MULTIPLIER + StrictMath.abs(b);
                try {
                    hash = hash * MULTIPLIER + Math.clamp((long) a, b, c);
                } catch (IllegalArgumentException invalidRange) {
                    hash = hash * MULTIPLIER + 7;
                }
            }
        }
        return hash;
    }

    static long probeLong(long[] inputs) {
        long hash = 1;
        for (long a : inputs) {
            for (long b : inputs) {
                long c = ~b;
                hash = hash * MULTIPLIER + Long.min(a, b);
                hash = hash * MULTIPLIER + Long.max(a, b);
                hash = hash * MULTIPLIER + Long.sum(a, b);
                hash = hash * MULTIPLIER + Long.compare(a, b);
                hash = hash * MULTIPLIER + Long.compareUnsigned(a, b);
                hash = hash * MULTIPLIER + Long.signum(a);
                hash = hash * MULTIPLIER + Long.highestOneBit(a);
                hash = hash * MULTIPLIER + Long.lowestOneBit(a);
                hash = hash * MULTIPLIER + StrictMath.min(a, b);
                hash = hash * MULTIPLIER + Math.max(a, b);
                hash = hash * MULTIPLIER + Math.abs(a);
                hash = hash * MULTIPLIER + StrictMath.abs(b);
                try {
                    hash = hash * MULTIPLIER + Math.clamp(a, b, c);
                } catch (IllegalArgumentException invalidRange) {
                    hash = hash * MULTIPLIER + 11;
                }
            }
        }
        return hash;
    }

    static long probeFloat(int[] inputs) {
        long hash = 1;
        for (int rawA : inputs) {
            for (int rawB : inputs) {
                float a = Float.intBitsToFloat(rawA);
                float b = Float.intBitsToFloat(rawB);
                hash = hash * MULTIPLIER + Float.floatToIntBits(a);
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(b);
                hash = hash * MULTIPLIER + Float.compare(a, b);
                hash = hash * MULTIPLIER + (Float.isNaN(a) ? 1 : 0);
                hash = hash * MULTIPLIER + (Float.isInfinite(b) ? 1 : 0);
                hash = hash * MULTIPLIER + (Float.isFinite(a) ? 1 : 0);
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(Float.min(a, b));
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(Math.max(a, b));
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(StrictMath.abs(a));
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(Math.signum(a));
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(StrictMath.copySign(a, b));
                hash = hash * MULTIPLIER + Float.floatToRawIntBits(Math.copySign(a, b));
                hash = hash * MULTIPLIER + Math.getExponent(a);
                hash = hash * MULTIPLIER + Float.floatToIntBits(Math.nextUp(a));
                hash = hash * MULTIPLIER + Float.floatToIntBits(StrictMath.nextDown(a));
                hash = hash * MULTIPLIER + Float.floatToIntBits(Math.ulp(a));
            }
        }
        return hash;
    }

    static long probeDouble(long[] inputs) {
        long hash = 1;
        for (long rawA : inputs) {
            for (long rawB : inputs) {
                double a = Double.longBitsToDouble(rawA);
                double b = Double.longBitsToDouble(rawB);
                hash = hash * MULTIPLIER + Double.doubleToLongBits(a);
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(b);
                hash = hash * MULTIPLIER + Double.compare(a, b);
                hash = hash * MULTIPLIER + (Double.isNaN(a) ? 1 : 0);
                hash = hash * MULTIPLIER + (Double.isInfinite(b) ? 1 : 0);
                hash = hash * MULTIPLIER + (Double.isFinite(a) ? 1 : 0);
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(Math.min(a, b));
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(Double.max(a, b));
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(Math.abs(a));
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(StrictMath.signum(a));
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(Math.copySign(a, b));
                hash = hash * MULTIPLIER + Double.doubleToRawLongBits(StrictMath.copySign(a, b));
                hash = hash * MULTIPLIER + StrictMath.getExponent(a);
                hash = hash * MULTIPLIER + Double.doubleToLongBits(StrictMath.nextUp(a));
                hash = hash * MULTIPLIER + Double.doubleToLongBits(Math.nextDown(a));
                hash = hash * MULTIPLIER + Double.doubleToLongBits(StrictMath.ulp(a));
            }
        }
        return hash;
    }

    static long probeCheckedInt(int[] inputs) {
        long hash = 1;
        for (int a : inputs) {
            for (int b : inputs) {
                for (int operation = 0; operation < 10; operation++) {
                    try {
                        int result = switch (operation) {
                            case 0 -> Math.addExact(a, b);
                            case 1 -> StrictMath.subtractExact(a, b);
                            case 2 -> Math.multiplyExact(a, b);
                            case 3 -> StrictMath.divideExact(a, b);
                            case 4 -> Math.floorDivExact(a, b);
                            case 5 -> StrictMath.ceilDivExact(a, b);
                            case 6 -> Math.incrementExact(a);
                            case 7 -> StrictMath.decrementExact(a);
                            case 8 -> Math.negateExact(a);
                            default -> StrictMath.absExact(a);
                        };
                        hash = hash * MULTIPLIER + result;
                    } catch (ArithmeticException overflow) {
                        hash = hash * MULTIPLIER + exceptionCode(overflow);
                    }
                }
            }
        }
        return hash;
    }

    static long probeCheckedLong(long[] inputs) {
        long hash = 1;
        for (long a : inputs) {
            for (long b : inputs) {
                for (int operation = 0; operation < 12; operation++) {
                    try {
                        long result = switch (operation) {
                            case 0 -> StrictMath.addExact(a, b);
                            case 1 -> Math.subtractExact(a, b);
                            case 2 -> StrictMath.multiplyExact(a, b);
                            case 3 -> Math.divideExact(a, b);
                            case 4 -> StrictMath.floorDivExact(a, b);
                            case 5 -> Math.ceilDivExact(a, b);
                            case 6 -> StrictMath.incrementExact(a);
                            case 7 -> Math.decrementExact(a);
                            case 8 -> StrictMath.negateExact(a);
                            case 9 -> Math.absExact(a);
                            case 10 -> Math.multiplyExact(a, (int) b);
                            default -> StrictMath.toIntExact(a);
                        };
                        hash = hash * MULTIPLIER + result;
                    } catch (ArithmeticException overflow) {
                        hash = hash * MULTIPLIER + exceptionCode(overflow);
                    }
                }
            }
        }
        return hash;
    }

    static long probeDivideInt(int[] inputs) {
        long hash = 1;
        for (int a : inputs) {
            for (int b : inputs) {
                int failures = 0;
                for (int operation = 0; operation < 10; operation++) {
                    try {
                        int result = switch (operation) {
                            case 0 -> Integer.divideUnsigned(a, b);
                            case 1 -> Integer.remainderUnsigned(a, b);
                            case 2 -> Math.floorDiv(a, b);
                            case 3 -> Math.floorMod(a, b);
                            case 4 -> Math.ceilDiv(a, b);
                            case 5 -> Math.ceilMod(a, b);
                            case 6 -> StrictMath.floorDiv(a, b);
                            case 7 -> StrictMath.floorMod(a, b);
                            case 8 -> StrictMath.ceilDiv(a, b);
                            default -> StrictMath.ceilMod(a, b);
                        };
                        hash = hash * MULTIPLIER + result;
                    } catch (ArithmeticException divideByZero) {
                        failures++;
                        hash = hash * MULTIPLIER + exceptionCode(divideByZero);
                    }
                }
                if (failures != (b == 0 ? 10 : 0)) throw new AssertionError("int division exception count");
            }
        }
        return hash;
    }

    static long probeDivideLong(long[] inputs) {
        long hash = 1;
        for (long a : inputs) {
            for (long b : inputs) {
                int failures = 0;
                for (int operation = 0; operation < 10; operation++) {
                    try {
                        long result = switch (operation) {
                            case 0 -> Long.divideUnsigned(a, b);
                            case 1 -> Long.remainderUnsigned(a, b);
                            case 2 -> Math.floorDiv(a, b);
                            case 3 -> Math.floorMod(a, b);
                            case 4 -> Math.ceilDiv(a, b);
                            case 5 -> Math.ceilMod(a, b);
                            case 6 -> StrictMath.floorDiv(a, b);
                            case 7 -> StrictMath.floorMod(a, b);
                            case 8 -> StrictMath.ceilDiv(a, b);
                            default -> StrictMath.ceilMod(a, b);
                        };
                        hash = hash * MULTIPLIER + result;
                    } catch (ArithmeticException divideByZero) {
                        failures++;
                        hash = hash * MULTIPLIER + exceptionCode(divideByZero);
                    }
                }
                if (failures != (b == 0 ? 10 : 0)) throw new AssertionError("long division exception count");
            }
        }
        return hash;
    }

    static long probeDivideMixed(long[] dividends, int[] divisors) {
        long hash = 1;
        for (long a : dividends) {
            for (int b : divisors) {
                int failures = 0;
                for (int operation = 0; operation < 8; operation++) {
                    try {
                        long result = switch (operation) {
                            case 0 -> Math.floorDiv(a, b);
                            case 1 -> Math.floorMod(a, b);
                            case 2 -> Math.ceilDiv(a, b);
                            case 3 -> Math.ceilMod(a, b);
                            case 4 -> StrictMath.floorDiv(a, b);
                            case 5 -> StrictMath.floorMod(a, b);
                            case 6 -> StrictMath.ceilDiv(a, b);
                            default -> StrictMath.ceilMod(a, b);
                        };
                        hash = hash * MULTIPLIER + result;
                    } catch (ArithmeticException divideByZero) {
                        failures++;
                        hash = hash * MULTIPLIER + exceptionCode(divideByZero);
                    }
                }
                if (failures != (b == 0 ? 8 : 0)) throw new AssertionError("mixed division exception count");
            }
        }
        return hash;
    }

    static long probeProducts(int[] ints, long[] longs) {
        long hash = 1;
        for (int a : ints) {
            for (int b : ints) {
                hash = hash * MULTIPLIER + Math.multiplyFull(a, b);
                hash = hash * MULTIPLIER + StrictMath.multiplyFull(a, b);
            }
        }
        for (long a : longs) {
            for (long b : longs) {
                hash = hash * MULTIPLIER + Math.multiplyHigh(a, b);
                hash = hash * MULTIPLIER + StrictMath.multiplyHigh(a, b);
                hash = hash * MULTIPLIER + Math.unsignedMultiplyHigh(a, b);
                hash = hash * MULTIPLIER + StrictMath.unsignedMultiplyHigh(a, b);
            }
        }
        return hash;
    }

    static long probePermuteInt(int[] inputs, int[] masks) {
        long hash = 1;
        for (int value : inputs) {
            for (int mask : masks) {
                hash = hash * MULTIPLIER + Integer.compress(value, mask);
                hash = hash * MULTIPLIER + Integer.expand(value, mask);
            }
        }
        return hash;
    }

    static long probePermuteLong(long[] inputs, long[] masks) {
        long hash = 1;
        for (long value : inputs) {
            for (long mask : masks) {
                hash = hash * MULTIPLIER + Long.compress(value, mask);
                hash = hash * MULTIPLIER + Long.expand(value, mask);
            }
        }
        return hash;
    }

    static int probeReferenceIdentity(Object value, Object other, Object[] references, int iterations) {
        Object nil = null;
        int count = 0;
        for (int i = 0; i < iterations; i++) {
            Object element = references[i & 3];
            if (value == value) count++;
            if (value != nil) count += 2;
            if (value == element) count += 4;
            if (element != other) count += 8;
        }
        return count;
    }

    private static long exceptionCode(ArithmeticException failure) {
        String message = failure.getMessage();
        return Long.MIN_VALUE + (message == null ? 0L : message.hashCode() & 0xffffffffL);
    }
}

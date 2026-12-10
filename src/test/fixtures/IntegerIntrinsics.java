public final class IntegerIntrinsics {
    private static void probeInt(int[] values, int[] distances, long[] output) {
        int index = 0;
        for (int value : values) {
            for (int distance : distances) {
                output[index++] = Integer.rotateLeft(value, distance);
                output[index++] = Integer.rotateRight(value, distance);
                output[index++] = Integer.reverseBytes(value);
                output[index++] = Integer.bitCount(value);
                output[index++] = Integer.numberOfLeadingZeros(value);
                output[index++] = Integer.numberOfTrailingZeros(value);
                output[index++] = Integer.toUnsignedLong(value);
            }
        }
    }

    private static void probeLong(long[] values, int[] distances, long[] output) {
        int index = 0;
        for (long value : values) {
            for (int distance : distances) {
                output[index++] = Long.rotateLeft(value, distance);
                output[index++] = Long.rotateRight(value, distance);
                output[index++] = Long.reverseBytes(value);
                output[index++] = Long.bitCount(value);
                output[index++] = Long.numberOfLeadingZeros(value);
                output[index++] = Long.numberOfTrailingZeros(value);
            }
        }
    }

    public static void main(String[] args) {
        int[] ints = {0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE, 1, 0x01234567, 0x80000010};
        long[] longs = {0, -1, Long.MIN_VALUE, Long.MAX_VALUE, 1, 0x0123456789abcdefL, 0x8000000000000010L};
        int[] distances = {Integer.MIN_VALUE, Integer.MAX_VALUE, -65, -64, -33, -32, -1, 0, 1, 31, 32, 33, 63, 64, 65};
        long[] intResults = new long[ints.length * distances.length * 7];
        long[] longResults = new long[longs.length * distances.length * 6];
        // Run each native entry twice so the first-call path is exercised on each invocation.
        for (int round = 0; round < 2; round++) {
            probeInt(ints, distances, intResults);
            probeLong(longs, distances, longResults);
            int index = 0;
            for (int value : ints) {
                for (int distance : distances) {
                    check(intResults[index++], Integer.rotateLeft(value, distance), "Integer.rotateLeft");
                    check(intResults[index++], Integer.rotateRight(value, distance), "Integer.rotateRight");
                    check(intResults[index++], Integer.reverseBytes(value), "Integer.reverseBytes");
                    check(intResults[index++], Integer.bitCount(value), "Integer.bitCount");
                    check(intResults[index++], Integer.numberOfLeadingZeros(value), "Integer.numberOfLeadingZeros");
                    check(intResults[index++], Integer.numberOfTrailingZeros(value), "Integer.numberOfTrailingZeros");
                    check(intResults[index++], Integer.toUnsignedLong(value), "Integer.toUnsignedLong");
                }
            }
            index = 0;
            for (long value : longs) {
                for (int distance : distances) {
                    check(longResults[index++], Long.rotateLeft(value, distance), "Long.rotateLeft");
                    check(longResults[index++], Long.rotateRight(value, distance), "Long.rotateRight");
                    check(longResults[index++], Long.reverseBytes(value), "Long.reverseBytes");
                    check(longResults[index++], Long.bitCount(value), "Long.bitCount");
                    check(longResults[index++], Long.numberOfLeadingZeros(value), "Long.numberOfLeadingZeros");
                    check(longResults[index++], Long.numberOfTrailingZeros(value), "Long.numberOfTrailingZeros");
                }
            }
        }
        System.out.println("Integer intrinsics verified");
    }

    private static void check(long actual, long expected, String operation) {
        if (actual != expected) throw new AssertionError(operation + " expected " + expected + " but got " + actual);
    }
}

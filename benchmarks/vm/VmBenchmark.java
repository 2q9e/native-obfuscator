import java.util.HexFormat;

public final class VmBenchmark {
    @FunctionalInterface
    private interface Kernel {
        long apply(long value, long other, int salt);
    }

    private static long checksum(Kernel kernel, int iterations, long seed) {
        long input = seed;
        long checksum = seed;
        for (int i = 0; i < iterations; i++) {
            long previous = input;
            input = input * 6364136223846793005L + 1442695040888963407L;
            long result = kernel.apply(input, previous, (int) (input >>> 32));
            checksum = (checksum ^ result) * 0x100000001b3L;
        }
        return checksum;
    }

    public static void main(String[] args) {
        Kernel kernel = switch (args[0]) {
            case "branch-loop" -> (value, other, salt) -> VmIntFixture.branchLoop((int) value, salt);
            case "switch" -> (value, other, salt) -> VmSwitchFixture.switches((int) value, salt);
            case "mixed-long" -> VmLongFixture::mixedLong;
            default -> throw new IllegalArgumentException("Unknown fixture " + args[0]);
        };
        long seed = Long.parseUnsignedLong(args[2], 16);
        int iterations = Integer.parseInt(args[3]);
        var hex = HexFormat.of();
        if (args[1].equals("probe")) {
            System.out.println("probe " + hex.toHexDigits(checksum(kernel, iterations, seed)));
            return;
        }
        int warmups = Integer.parseInt(args[4]);
        int trials = Integer.parseInt(args[5]);
        long[] warmupChecksums = new long[warmups];
        long[] trialChecksums = new long[trials];
        long[] trialTimes = new long[trials];
        for (int i = 0; i < warmups; i++) {
            warmupChecksums[i] = checksum(kernel, iterations, seed + i);
        }
        for (int i = 0; i < trials; i++) {
            long started = System.nanoTime();
            trialChecksums[i] = checksum(kernel, iterations, seed + warmups + i);
            trialTimes[i] = System.nanoTime() - started;
        }
        for (int i = 0; i < warmups; i++) {
            System.out.println("warmup " + i + " " + hex.toHexDigits(warmupChecksums[i]));
        }
        for (int i = 0; i < trials; i++) {
            System.out.println("trial " + i + " " + trialTimes[i] + " " + hex.toHexDigits(trialChecksums[i]));
        }
    }
}

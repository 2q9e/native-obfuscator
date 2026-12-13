import example.framemeter.FrameStats;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Random;

public class FrameStatsSmoke {
    public static void main(String[] args) throws ReflectiveOperationException {
        boolean isNative = Modifier.isNative(FrameStats.class.getMethod("summarize", long[].class).getModifiers());
        if (isNative != Boolean.parseBoolean(args[0])) {
            throw new AssertionError("Unexpected native method status: " + isNative);
        }
        long[] frames = new long[FrameStats.WINDOW_SIZE];
        Arrays.fill(frames, 16_000_000L);
        verify(frames);
        frames[0] = frames[frames.length - 1] = 200_000_000L;
        verify(frames);
        Arrays.fill(frames, 1);
        verify(frames);

        Random random = new Random(42);
        for (int test = 0; test < 250; test++) {
            for (int frame = 0; frame < frames.length; frame++) {
                frames[frame] = 1 + random.nextInt(1_000_000_000);
            }
            verify(frames);
        }
        System.out.println("Frame statistics matched all 253 vectors (native=" + isNative + ")");
    }

    private static void verify(long[] frames) {
        long[] sorted = frames.clone();
        Arrays.sort(sorted);
        long average = sorted.length * 1_000_000_000L / Arrays.stream(sorted).sum();
        long low = 2_000_000_000L / (sorted[sorted.length - 1] + sorted[sorted.length - 2]);
        long result = FrameStats.summarize(frames);
        if ((result >>> 32) != average || (result & 0xFFFF_FFFFL) != low) {
            throw new AssertionError("Frame statistics did not match the reference");
        }
    }
}

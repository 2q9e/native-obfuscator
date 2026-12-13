package example.framemeter;

public final class FrameStats {
    public static final int WINDOW_SIZE = 120;

    private FrameStats() {
    }

    // The caller supplies 120 positive durations of at most one second.
    // Pack average FPS in the high word and 1% low FPS in the low word.
    public static long summarize(long[] durations) {
        long total = 0;
        long slowest = 0;
        long secondSlowest = 0;
        for (int index = 0; index < WINDOW_SIZE; index++) {
            long duration = durations[index];
            total += duration;
            if (duration >= slowest) {
                secondSlowest = slowest;
                slowest = duration;
            } else if (duration > secondSlowest) {
                secondSlowest = duration;
            }
        }
        long averageFps = WINDOW_SIZE * 1_000_000_000L / total;
        long lowFps = 2_000_000_000L / (slowest + secondSlowest);
        return averageFps << 32 | lowFps;
    }
}

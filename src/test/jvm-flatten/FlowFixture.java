// Control-flow fixture for the --jvm-flatten-seed pass. The eligible methods (statement-level
// control flow at empty-stack block boundaries) must be flattened and still behave identically;
// the trailing methods exercise the fall-back path (try/catch, switch, too few blocks).
public class FlowFixture {
    public static int loops(int n) {
        int s = 0;
        for (int i = 0; i < n; i++) {
            if ((i & 1) == 0) s += i; else s -= 1;
        }
        return s;
    }

    public static int nested(int a, int b) {
        int r = 0;
        if (a > b) {
            if (a > 10) r = a * 2; else r = a + b;
        } else {
            while (b > 0) { r += b; b--; }
        }
        return r;
    }

    public static long dividedShifts(long x) {
        long t = 0;
        int guard = 0;
        while (x != 0 && guard < 100) { t += x; x >>>= 1; guard++; }
        return t;
    }

    public static int maxScan(int[] v) {
        if (v == null) return -1;
        int m = Integer.MIN_VALUE;
        for (int x : v) {
            if (x > m) m = x;
            if (m > 1000) return 1000;
        }
        return m;
    }

    public static String concatRefs(int k) {
        String acc = "";
        Object tag = null;
        for (int i = 0; i < k; i++) {
            if (i % 2 == 0) { tag = "e"; acc = acc + tag; }
            else { tag = Integer.valueOf(i); acc = acc + tag; }
        }
        return acc + (tag == null ? "_" : "!");
    }

    public static double doubleStats(double[] xs) {
        if (xs == null || xs.length == 0) return 0.0;
        double sum = 0.0;
        double max = xs[0];
        int i = 0;
        while (i < xs.length) {
            double v = xs[i];
            if (v > max) max = v;
            sum += v;
            i++;
        }
        return sum + max;
    }

    public static float floatScale(int n) {
        float acc = 1.0f;
        int i = 0;
        while (i < n) {
            if ((i & 1) == 0) acc *= 1.5f; else acc -= 0.25f;
            i++;
        }
        return acc;
    }

    public static int arrayFill(int k) {
        int[] buf = new int[8];
        int s = 0;
        int i = 0;
        while (i < k) {
            buf[i & 7] = i * 2;
            if (buf[i & 7] > s) s += buf[i & 7];
            i++;
        }
        return s;
    }

    public static int withTry(int a) {
        try { return 100 / a; } catch (ArithmeticException e) { return -7; }
    }

    public static int withSwitch(int a) {
        switch (a) { case 1: return 11; case 5: return 55; default: return a; }
    }
}

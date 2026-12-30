package com.example.evm;

/** Pure integer logic, the kind the numeric VM takes whole. Called from the entrypoint. */
public final class SecretLogic {
    private SecretLogic() {}

    public static int derive(int seed) {
        int x = seed;
        for (int i = 0; i < 8; i++) {
            x = (x * 1103515245 + 12345) ^ (x >>> 7);
            x = x + ((x << 11) ^ (x >>> 3));
        }
        return x & 0x7fffffff;
    }
}

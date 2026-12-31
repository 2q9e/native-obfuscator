package dev.nativeobfuscator;

/**
 * The class method-count guard must reserve the <clinit> that registration adds to a class without one,
 * so a plan whose final count would exceed 65535 is rejected (#18).
 */
public final class MethodLimitTest {
    public static void main(String[] args) {
        int max = Protector.MAX_METHODS; // 65535

        // Subtotal 65534, no existing initializer -> final 65535: accept.
        check(!Protector.exceedsMethodLimit(max - 1, 0, 0, true), "65534 + reserved clinit should fit exactly");
        // Subtotal 65535, initializer already present -> final 65535: accept.
        check(!Protector.exceedsMethodLimit(max, 0, 0, false), "65535 with an existing clinit should fit");
        // Subtotal 65535, no initializer -> final 65536: reject (the fixed case).
        check(Protector.exceedsMethodLimit(max, 0, 0, true), "65535 + reserved clinit must be rejected");

        // The reserved slot is charged once, not per method: several selected methods with bridges.
        // original 65530, two already-added methods, this method adds 2 bridges, plus one clinit = 65535.
        check(!Protector.exceedsMethodLimit(65530, 2, 2, true), "multi-method subtotal of exactly 65535 should fit");
        // One more added method tips it over.
        check(Protector.exceedsMethodLimit(65530, 3, 2, true), "multi-method subtotal of 65536 must be rejected");

        // Without an added initializer the same subtotal fits.
        check(!Protector.exceedsMethodLimit(65530, 3, 2, false), "no reserved clinit leaves room for 65535");

        System.out.println("MethodLimitTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

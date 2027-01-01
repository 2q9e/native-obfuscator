package dev.nativeobfuscator;

/**
 * The per-target timeout-retry budget is shared across the primary and companion build stages: the
 * companion continues with whatever the primary left, never a fresh full budget, and never a negative
 * one (#22).
 */
public final class CompanionRetryBudgetTest {
    public static void main(String[] args) {
        // Primary succeeded on its first attempt: the companion still has the whole budget.
        check(NativeTarget.remainingBudget(1, 0) == 1, "first-try primary leaves the full budget");
        // Primary spent its only retry: the companion gets none.
        check(NativeTarget.remainingBudget(1, 1) == 0, "a primary retry leaves none for the companion");
        // Larger budget, partially spent.
        check(NativeTarget.remainingBudget(2, 1) == 1, "the companion continues the remaining budget");
        check(NativeTarget.remainingBudget(3, 0) == 3, "an unspent budget passes through whole");
        // An explicit zero-retry setting grants no retries to either stage.
        check(NativeTarget.remainingBudget(0, 0) == 0, "zero retries stays zero");
        // Defensive: never negative.
        check(NativeTarget.remainingBudget(1, 2) == 0, "the remaining budget never goes negative");

        System.out.println("CompanionRetryBudgetTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

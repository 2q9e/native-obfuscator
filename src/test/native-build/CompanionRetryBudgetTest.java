package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * The per-target timeout-retry budget is shared across the primary and companion build stages: the
 * companion continues with whatever the primary left, never a fresh full budget, and never a negative
 * one (#22).
 */
public final class CompanionRetryBudgetTest {
    public static void main(String[] args) throws Exception {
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

        for (var target : List.of(NativeTarget.MACOS_X64, NativeTarget.MACOS_ARM64)) {
            simulate(target, 1, 1, false);
            simulate(target, 1, 2, false);
            simulate(target, NativeTarget.remainingBudget(1, 1), 1, false);
            simulate(target, 2, 0, true);
        }
        System.out.println("CompanionRetryBudgetTest OK");
    }

    private static void simulate(NativeTarget target, int budget, int timeouts, boolean permanent) throws Exception {
        Path dir = Files.createTempDirectory("companion-");
        var attempts = new ArrayList<Path>();
        try {
            Path primary = Files.writeString(dir.resolve("translated.o"), "original");
            try {
                byte[] result = target.compileCompanion(dir, budget, output -> {
                    check(!attempts.contains(output.getParent()), "reused attempt directory");
                    attempts.add(output.getParent());
                    Files.writeString(output, "partial");
                    if (permanent) throw new IOException("permanent");
                    if (attempts.size() <= timeouts) throw new NativeTarget.CompilationTimeout("fixture", 1);
                    return new byte[] { 42 };
                });
                check(!permanent && timeouts <= budget && result[0] == 42, "unexpected successful result");
            } catch (IOException expected) {
                check(permanent ? expected.getMessage().equals("permanent")
                    : timeouts > budget && expected.getMessage().contains(target.key), "unexpected failure");
            }
            check(attempts.size() == (permanent ? 1 : Math.min(timeouts, budget) + 1), "wrong retry count");
            for (int i = 0; i < Math.min(attempts.size(), timeouts); i++)
                check(!Files.exists(attempts.get(i)), "partial attempt still present");
            check(Files.readString(primary).equals("original"), "primary object was replaced");
        } finally {
            try (var paths = Files.walk(dir)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

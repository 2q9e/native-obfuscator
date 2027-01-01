package dev.nativeobfuscator;

/**
 * apply and restore must reject --dry-run (and a config layer's workflow.dryRun) at parse time, so a
 * preview request can never silently perform a release operation. harden still accepts it (#6).
 */
public final class DryRunScopeTest {
    public static void main(String[] args) throws Exception {
        rejects(new String[] {"apply", "--dry-run", "--staged", "s.jar", "--output", "r.jar"}, "apply --dry-run");
        rejects(new String[] {"restore", "--dry-run", "--output", "r.jar"}, "restore --dry-run");

        // harden still previews.
        ConfigOptions.parse(new String[] {"harden", "--dry-run", "--input", "i.jar", "--output", "o.jar",
            "--include", "x"});

        System.out.println("DryRunScopeTest OK");
    }

    private static void rejects(String[] arguments, String label) throws Exception {
        try {
            ConfigOptions.parse(arguments);
            throw new AssertionError(label + " should have been rejected");
        } catch (IllegalArgumentException expected) {
            check(String.valueOf(expected.getMessage()).contains("--dry-run"), label + ": " + expected.getMessage());
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

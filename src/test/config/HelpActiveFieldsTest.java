package dev.nativeobfuscator;

/**
 * Command-specific configuration help must list only fields that command can use. Fields whose value a
 * command always rejects are hidden from its help but remain in the unfiltered help and on commands that
 * accept them (#19).
 */
public final class HelpActiveFieldsTest {
    public static void main(String[] args) {
        String analyze = ConfigOptions.help(ConfigOptions.Command.ANALYZE);
        String harden = ConfigOptions.help(ConfigOptions.Command.HARDEN);
        String protect = ConfigOptions.help(ConfigOptions.Command.PROTECT);
        String apply = ConfigOptions.help(ConfigOptions.Command.APPLY);
        String all = ConfigOptions.help(null);

        // analyze rejects these outright, so its help must not advertise them.
        for (String flag : new String[] {"--output", "--emit-c", "--report-native-sizes",
            "--max-native-bytes", "--native-timeout-seconds", "--native-retries"})
            check(!analyze.contains(flag), "analyze help still lists " + flag);

        // harden rejects these outright.
        check(!harden.contains("--emit-c"), "harden help still lists --emit-c");
        check(!harden.contains("--confirm-overwrite"), "harden help still lists --confirm-overwrite");

        // The fields remain usable, and visible, on the commands that accept them.
        check(protect.contains("--emit-c"), "protect help dropped --emit-c");
        check(protect.contains("--output"), "protect help dropped --output");
        check(protect.contains("--report-native-sizes"), "protect help dropped --report-native-sizes");
        check(apply.contains("--confirm-overwrite"), "apply help dropped --confirm-overwrite");

        // The unfiltered help retains the complete field list.
        for (String flag : new String[] {"--output", "--emit-c", "--report-native-sizes", "--confirm-overwrite"})
            check(all.contains(flag), "unfiltered help dropped " + flag);

        // A genuinely supported field stays visible on its command.
        check(analyze.contains("--min-instructions"), "analyze help dropped a usable field");

        System.out.println("HelpActiveFieldsTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

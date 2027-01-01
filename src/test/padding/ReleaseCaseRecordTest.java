package dev.nativeobfuscator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * On a case-insensitive directory, two spellings of one release file must share a promotion record, so a
 * deploy that writes Release.jar and a rollback that spells it release.jar find the same record. On a
 * case-sensitive directory, differently cased releases stay independent (#21).
 */
public final class ReleaseCaseRecordTest {
    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("release-case");
        Path dir = Files.createDirectories(root.resolve("Rel"));
        Path state = root.resolve("state");
        Path staged = write(root.resolve("stage.jar"), "AAAA");

        if (caseInsensitive(dir)) {
            // Promote using one spelling of both the file name and a parent component.
            Path applyPath = dir.resolve("App.jar");
            var applied = Workflow.apply(staged, applyPath, state, true, sha256(staged));
            check(applied.status().equals("applied"), "apply status " + applied.status());

            // Roll back using a different casing of the file name and the parent: the same file.
            Path restorePath = root.resolve("rEL").resolve("app.jar");
            var restored = Workflow.restore(restorePath, state);
            check(restored.status().equals("restored"),
                "case-insensitive restore should find the record, got " + restored.status());
            System.out.println("ReleaseCaseRecordTest OK (case-insensitive)");
        } else {
            // Two differently cased names are distinct files and keep separate state.
            Path upper = write(dir.resolve("App.jar"), "OLD");
            var applied = Workflow.apply(staged, upper, state, true, sha256(staged));
            check(applied.status().equals("applied"), "apply status " + applied.status());

            Path lower = dir.resolve("app.jar"); // a different file on this directory
            try {
                Workflow.restore(lower, state);
                throw new AssertionError("a differently cased release should have no record here");
            } catch (java.io.IOException expected) {
                check(expected.getMessage().contains("No promotion record"),
                    "unexpected restore error: " + expected.getMessage());
            }
            var restored = Workflow.restore(upper, state); // original spelling still works
            check(restored.status().equals("restored"), "original-case restore status " + restored.status());
            System.out.println("ReleaseCaseRecordTest OK (case-sensitive)");
        }
    }

    private static boolean caseInsensitive(Path dir) throws Exception {
        Path probe = dir.resolve("casecheck.tmp");
        Files.writeString(probe, "x");
        try {
            return Files.exists(dir.resolve("CASECHECK.TMP"));
        } finally {
            Files.deleteIfExists(probe);
        }
    }

    private static Path write(Path path, String content) throws Exception {
        Files.writeString(path, content);
        return path;
    }

    private static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(Files.readAllBytes(path)));
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

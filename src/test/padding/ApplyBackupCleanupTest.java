package dev.nativeobfuscator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

/**
 * A promotion must never leave a backup in the state directory without a record. This exercises the
 * apply/restore cycle and asserts backups do not accumulate across repeated promotions (#20). The
 * injected temporary-file-creation failure is covered by the integration pipeline; here the fix is that
 * the backup is created inside the same cleanup scope as the staging copy.
 */
public final class ApplyBackupCleanupTest {
    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("apply-cleanup");
        Path releaseDir = Files.createDirectories(root.resolve("release"));
        Path state = root.resolve("state");
        Path stagedA = write(root.resolve("stageA.jar"), "AAAA");
        Path stagedB = write(root.resolve("stageB.jar"), "BBBB");

        // A promotion onto a fresh target creates no backup.
        Path fresh = releaseDir.resolve("fresh.jar");
        Path freshState = root.resolve("fresh-state");
        var freshApply = Workflow.apply(stagedA, fresh, freshState, false, sha256(stagedA));
        check(freshApply.status().equals("applied"), "fresh apply status " + freshApply.status());
        check(backups(freshState).isEmpty(), "a fresh promotion made a backup: " + backups(freshState));

        // Replacing an existing release makes exactly one backup, recorded by the active promotion.
        Path release = write(releaseDir.resolve("app.jar"), "OLD");
        var first = Workflow.apply(stagedA, release, state, true, sha256(stagedA));
        check(first.status().equals("applied"), "first apply status " + first.status());
        check(backups(state).size() == 1, "replacement should leave one backup, found " + backups(state));
        check(Files.readString(release).equals("AAAA"), "release not replaced");

        // Restore reverts the release; its backup is retained as the recovery copy.
        var restored = Workflow.restore(release, state);
        check(restored.status().equals("restored"), "restore status " + restored.status());
        check(Files.readString(release).equals("OLD"), "restore did not revert the release");
        check(backups(state).size() == 1, "restore should retain the recovery backup, found " + backups(state));

        // A further promotion after restore must replace, not accumulate, the earlier backup.
        var third = Workflow.apply(stagedB, release, state, true, sha256(stagedB));
        check(third.status().equals("applied"), "third apply status " + third.status());
        check(backups(state).size() == 1, "backups accumulated across attempts: " + backups(state));
        check(Files.readString(release).equals("BBBB"), "release not replaced on third apply");

        System.out.println("ApplyBackupCleanupTest OK");
    }

    private static List<String> backups(Path state) throws Exception {
        if (!Files.isDirectory(state)) return List.of();
        try (Stream<Path> entries = Files.list(state)) {
            return entries.map(p -> p.getFileName().toString())
                .filter(name -> name.startsWith("backup-")).sorted().toList();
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

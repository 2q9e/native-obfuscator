package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;

/** Exercises the file transaction with inert bytes in a fresh, isolated directory. */
public final class PromotionTest {
    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("promotion-fixture-");
        try {
            Path staged = Files.writeString(work.resolve("staged.jar"), "candidate");
            Path release = work.resolve("release.jar");
            Path state = work.resolve("state");
            String digest = HexFormat.of().formatHex(Archive.sha256().digest(Files.readAllBytes(staged)));
            preparationFailures(work, staged, digest);
            caseHandling(work, staged, digest);
            Workflow.apply(staged, release, state, false, digest);
            Workflow.restore(release, state);
            check(!Files.exists(release));

            boolean posix = Files.getFileAttributeView(work, PosixFileAttributeView.class) != null;
            for (String mode : List.of("rw-------", "rw-r-----", "r--r--r--")) {
                Files.writeString(release, "previous");
                if (posix) Files.setPosixFilePermissions(release, PosixFilePermissions.fromString(mode));
                var result = Workflow.apply(staged, release, state, true, digest);
                check(result.backup().matches("backup-[0-9a-f-]{36}[.]jar"));
                Path backup = state.resolve(result.backup());
                check(Files.readString(backup).equals("previous"));
                if (posix) {
                    check(mode(backup).equals("rw-------"));
                    check(mode(release).equals(mode));
                    Path record = record(state);
                    var original = load(record);
                    var invalid = load(record);
                    invalid.setProperty("previousPosix", "rwxrwxrwx");
                    save(record, invalid);
                    try {
                        Workflow.restore(release, state);
                        throw new AssertionError();
                    } catch (IOException expected) {
                        check(Files.readString(release).equals("candidate"));
                    }
                    save(record, original);
                }
                Workflow.restore(release, state);
                check(Files.readString(release).equals("previous"));
                if (posix) check(mode(release).equals(mode) && mode(backup).equals("rw-------"));
                Files.delete(release);
            }

            Files.writeString(release, "legacy");
            var result = Workflow.apply(staged, release, state, true, digest);
            Path file = record(state);
            var legacy = load(file);
            legacy.setProperty("version", "1");
            legacy.keySet().removeAll(List.of("releaseKey", "accessId", "previousPosix", "previousOwner", "previousGroup"));
            String oldName = "backup-" + java.util.UUID.randomUUID() + ".jar";
            Files.move(state.resolve(result.backup()), state.resolve(oldName));
            legacy.setProperty("backup", oldName);
            save(file, legacy);
            Workflow.restore(release, state);
            check(Files.readString(release).equals("legacy"));
            if (posix) {
                check(mode(release).equals("rw-------"));
                Files.setPosixFilePermissions(release, PosixFilePermissions.fromString("rw-r-----"));
                var replacement = Workflow.apply(staged, release, state, true, digest);
                var previous = load(file);
                previous.setProperty("version", "1");
                previous.keySet().removeAll(List.of("accessId", "previousOwner", "previousGroup"));
                save(file, previous);
                Workflow.restore(release, state);
                check(mode(release).equals("rw-r-----"));
                check(mode(state.resolve(replacement.backup())).equals("rw-------"));
            }
        } finally {
            try (var files = Files.walk(work)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }

    private static void preparationFailures(Path work, Path staged, String digest) throws IOException {
        Path state = Files.createDirectory(work.resolve("failure-state"));
        Path release = Files.writeString(work.resolve("failure.jar"), "original");
        Path unrelated = Files.writeString(state.resolve("other.jar"), "leave alone");
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Workflow.apply(staged, release, state, true, digest, (dir, prefix, suffix) -> {
                    check(Files.isSameFile(dir, work));
                    try (var files = Files.list(state)) {
                        check(files.anyMatch(file -> file.getFileName().toString().startsWith("backup-")));
                    }
                    throw new IOException("fixture temporary creation");
                });
                throw new AssertionError();
            } catch (IOException expected) {
                check(expected.getMessage().equals("fixture temporary creation"));
            }
            try (var files = Files.list(state)) {
                check(files.allMatch(file -> file.equals(unrelated) || file.toString().endsWith(".lock")));
            }
            check(Files.readString(release).equals("original") && Files.readString(staged).equals("candidate"));
        }
        Workflow.apply(staged, release, state, true, digest);
        Workflow.restore(release, state);
        check(Files.readString(release).equals("original"));
        Path record = record(state);
        byte[] saved = Files.readAllBytes(record);
        Path oldBackup = state.resolve(load(record).getProperty("backup"));
        Path kept = Files.move(oldBackup, work.resolve("kept-backup"));
        Files.createDirectory(oldBackup);
        try {
            Workflow.apply(staged, release, state, true, digest);
            throw new AssertionError();
        } catch (IOException expected) {
            check(expected.getMessage().contains("Previous backup"));
            check(java.util.Arrays.equals(saved, Files.readAllBytes(record)));
            check(Files.readString(release).equals("original"));
        }
        Files.delete(oldBackup);
        Files.move(kept, oldBackup);
        try (var files = Files.list(state)) {
            check(files.filter(p -> p.getFileName().toString().startsWith("backup-")).count() == 1);
        }
        try {
            Workflow.apply(staged, release, state, true, digest, (dir, prefix, suffix) -> {
                if (Files.isSameFile(dir, state) && Files.readString(release).equals("candidate"))
                    throw new IOException("fixture final record");
                return Files.createTempFile(dir, prefix, suffix);
            });
            throw new AssertionError();
        } catch (IOException expected) {
            check(expected.getMessage().equals("fixture final record"));
        }
        Properties prepared = load(record(state));
        check(prepared.getProperty("status").equals("prepared"));
        check(Files.readString(state.resolve(prepared.getProperty("backup"))).equals("original"));
        Workflow.restore(release, state);
        check(Files.readString(release).equals("original") && Files.readString(unrelated).equals("leave alone"));
    }

    private static void caseHandling(Path work, Path staged, String digest) throws IOException {
        Path dir = Files.createDirectory(work.resolve("ReleaseFolder"));
        Path first = dir.resolve("Application.jar");
        Path second = dir.resolve("application.jar");
        Path state = work.resolve("case-state");
        Workflow.apply(staged, first, state, false, digest);
        if (Files.exists(second)) {
            Workflow.restore(second, state);
            check(!Files.exists(first));
            Files.writeString(first, "prior");
            Workflow.apply(staged, second, state, true, digest);
            Path alias = work.resolve("releasefolder").resolve("Application.jar");
            Workflow.restore(Files.exists(alias) ? alias : first, state);
            check(Files.readString(first).equals("prior"));
            // A previous version hashed the caller's original spelling.
            Workflow.apply(staged, first, state, true, digest);
            Path file = record(state);
            var properties = load(file);
            String spelling = second.toAbsolutePath().normalize().toString();
            properties.remove("releaseKey");
            properties.setProperty("release", spelling);
            save(file, properties);
            String name = HexFormat.of().formatHex(Archive.sha256().digest(
                spelling.getBytes(java.nio.charset.StandardCharsets.UTF_8))) + ".properties";
            Path aliasFile = state.resolve(name);
            Files.move(file, aliasFile);
            var duplicate = load(aliasFile);
            duplicate.setProperty("release", first.toRealPath().toString());
            save(file, duplicate);
            try {
                Workflow.restore(first, state);
                throw new AssertionError();
            } catch (IOException expected) {
                check(expected.getMessage().contains("Multiple active"));
                check(Files.readString(first).equals("candidate"));
            }
            duplicate.setProperty("status", "restored");
            save(file, duplicate);
            Workflow.restore(first, state);
            check(Files.readString(second).equals("prior"));
        } else {
            Workflow.apply(staged, second, state, false, digest);
            Workflow.restore(first, state);
            check(!Files.exists(first) && Files.exists(second));
            Workflow.restore(second, state);
            check(!Files.exists(second));
        }
    }

    private static Path record(Path state) throws IOException {
        try (var files = Files.list(state)) {
            return files.filter(file -> file.toString().endsWith(".properties")).findFirst().orElseThrow();
        }
    }

    private static String mode(Path file) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(file));
    }

    private static Properties load(Path file) throws IOException {
        var record = new Properties();
        try (var in = Files.newInputStream(file)) { record.load(in); }
        return record;
    }

    private static void save(Path file, Properties record) throws IOException {
        try (var out = Files.newOutputStream(file)) { record.store(out, "fixture"); }
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}

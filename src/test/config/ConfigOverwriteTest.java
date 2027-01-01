package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * A build must reject a destination that resolves to one of its configuration files, so it never
 * overwrites the settings it just read, and it must preserve those files (#14).
 */
public final class ConfigOverwriteTest {
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("config-overwrite-");
        Path base = dir.resolve("base.json");
        Path overlay = dir.resolve("overlay.json");
        byte[] baseBytes = "{\"native\":{\"vmSeed\":1}}".getBytes(StandardCharsets.UTF_8);
        byte[] overlayBytes = "{\"native\":{\"vmSeed\":2}}".getBytes(StandardCharsets.UTF_8);
        Files.write(base, baseBytes);
        Files.write(overlay, overlayBytes);
        var configs = List.of(base, overlay);

        rejects(base, configs, "matching the base config");
        rejects(overlay, configs, "matching the overlay config");
        // A relative spelling of the same path is still a collision after normalization.
        rejects(dir.resolve(".").resolve("base.json"), configs, "relative spelling of the base config");

        // A distinct output is accepted.
        ConfigOptions.rejectConfigOverwrite(dir.resolve("out.jar"), configs);

        // The configuration files are untouched.
        check(java.util.Arrays.equals(Files.readAllBytes(base), baseBytes), "base.json must be preserved");
        check(java.util.Arrays.equals(Files.readAllBytes(overlay), overlayBytes), "overlay.json must be preserved");

        // The parser carries the configuration paths through resolution so the check can run.
        var parsed = ConfigOptions.parse(new String[] {"harden", "--config", base.toString(),
            "--config", overlay.toString()});
        check(parsed.configs().size() == 2, "parse must retain both configuration paths");

        System.out.println("ConfigOverwriteTest OK");
    }

    private static void rejects(Path output, List<Path> configs, String label) {
        try {
            ConfigOptions.rejectConfigOverwrite(output, configs);
            throw new AssertionError("should reject " + label);
        } catch (IllegalArgumentException expected) {
            check(expected.getMessage().contains("configuration file"), label + ": " + expected.getMessage());
        } catch (java.io.IOException io) {
            throw new AssertionError(io);
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

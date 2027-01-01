package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * A base class must only be treated as having a versioned override when the archive declares
 * Multi-Release: true and the versioned directory names an active, valid release (#5).
 */
public final class VersionedSelectionTest {
    private static final String WORKER = "META-INF/versions/21/demo/Worker.class";

    public static void main(String[] args) {
        // No multi-release attribute, no versioned entry: no override.
        check(Protector.versionedClasses(jar(false, false, null)).isEmpty(), "plain jar");

        // No multi-release attribute, but a versioned entry the JVM would ignore: no override.
        check(Protector.versionedClasses(jar(false, true, WORKER)).isEmpty(), "inactive versioned entry");

        // Multi-Release: true with a non-numeric directory the JVM ignores: no override.
        check(Protector.versionedClasses(jar(true, true, "META-INF/versions/other/demo/Worker.class")).isEmpty(),
            "invalid versioned directory");

        // Multi-Release: true with an active version 21 override: a real override.
        check(Protector.versionedClasses(jar(true, true, WORKER)).equals(Set.of("demo/Worker")),
            "active version 21 override");

        System.out.println("VersionedSelectionTest OK");
    }

    private static Map<String, byte[]> jar(boolean multiRelease, boolean extraEntry, String extraPath) {
        var files = new LinkedHashMap<String, byte[]>();
        String manifest = "Manifest-Version: 1.0\r\n" + (multiRelease ? "Multi-Release: true\r\n" : "") + "\r\n";
        files.put("META-INF/MANIFEST.MF", manifest.getBytes(StandardCharsets.UTF_8));
        files.put("demo/Worker.class", new byte[] {(byte) 0xCA, (byte) 0xFE});
        if (extraEntry) files.put(extraPath, new byte[] {(byte) 0xCA, (byte) 0xFE});
        return files;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

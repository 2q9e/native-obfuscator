package dev.nativeobfuscator;

import java.util.LinkedHashMap;
import java.util.Map;

/** read-watermark must find the ID whether it sits at the root or in a packaged application directory (#3). */
public final class WatermarkLayoutTest {
    public static void main(String[] args) throws Exception {
        byte[] mark = JarWatermark.encode("project:build-42");

        // Plain JAR / protect-jvm: watermark at the root META-INF.
        check("project:build-42".equals(JarWatermark.read(Map.of(JarWatermark.ENTRY, mark))), "root lookup");

        // Spring Boot JAR: JNI build writes it under BOOT-INF/classes/.
        var boot = new LinkedHashMap<String, byte[]>();
        boot.put("BOOT-INF/classes/example/App.class", new byte[] {1});
        boot.put("BOOT-INF/lib/dep.jar", new byte[] {2});
        boot.put("BOOT-INF/classes/" + JarWatermark.ENTRY, mark);
        check("project:build-42".equals(JarWatermark.read(boot)), "BOOT-INF lookup");

        // WAR: under WEB-INF/classes/.
        var war = new LinkedHashMap<String, byte[]>();
        war.put("WEB-INF/classes/example/App.class", new byte[] {1});
        war.put("WEB-INF/classes/" + JarWatermark.ENTRY, mark);
        check("project:build-42".equals(JarWatermark.read(war)), "WEB-INF lookup");

        // Genuinely unmarked archive still reports a missing watermark.
        expectFailure(() -> JarWatermark.read(Map.of("example/App.class", new byte[] {1})), "Missing");

        // Conflicting root and application IDs must not silently report a stale label.
        var conflict = new LinkedHashMap<String, byte[]>();
        conflict.put(JarWatermark.ENTRY, mark);
        conflict.put("BOOT-INF/classes/example/App.class", new byte[] {1});
        conflict.put("BOOT-INF/classes/" + JarWatermark.ENTRY, JarWatermark.encode("project:other"));
        expectFailure(() -> JarWatermark.read(conflict), "Conflicting");

        System.out.println("WatermarkLayoutTest OK");
    }

    private interface Action { void run() throws Exception; }

    private static void expectFailure(Action action, String fragment) {
        try {
            action.run();
            throw new AssertionError("expected a failure containing " + fragment);
        } catch (Exception expected) {
            check(String.valueOf(expected.getMessage()).contains(fragment),
                "expected message with " + fragment + ", got " + expected.getMessage());
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

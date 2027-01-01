package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/** Archive-only checks. No generated classes are loaded. */
public final class ArchiveContractsTest {
    public static void main(String[] args) throws Exception {
        watermarks();
        runtimeInventory();
        manifestHeaders();
        multiRelease();
        jsonReferences();
    }

    private static void runtimeInventory() {
        String one = "Runtime" + "0".repeat(32);
        String two = "Runtime" + "1".repeat(32);
        for (boolean named : List.of(false, true)) {
            var module = new ModuleArchives.Layout(Set.of(), named, false);
            String real = module.loader(one) + ".class";
            String similar = "demo/" + one + ".class";
            String root = "META-INF/" + one + "/libraries.zip";
            var entries = new java.util.LinkedHashSet<>(List.of(similar, real, root));
            check(module.runtimeIds(entries, Set.of(similar)).equals(Set.of(one)));
            check(module.runtimeIds(entries.reversed(), Set.of(similar)).equals(Set.of(one)));
            check(module.runtimeIds(entries, Set.of(real)).isEmpty());
            check(module.runtimeIds(Set.of(similar, root), Set.of()).isEmpty());
            entries.add(module.loader(two) + ".class");
            check(module.runtimeIds(entries, Set.of()).equals(Set.of(one)));
            entries.add("META-INF/" + two + "/libraries.zip");
            check(module.runtimeIds(entries, Set.of()).equals(Set.of(one, two)));
        }
    }

    private static void watermarks() throws IOException {
        String entry = JarWatermark.ENTRY;
        byte[] marker = JarWatermark.encode("project:build-42");
        for (String root : List.of("", "BOOT-INF/classes/", "WEB-INF/classes/")) {
            var entries = new LinkedHashMap<String, byte[]>();
            rejects(() -> JarWatermark.read(entries), "Missing release watermark");
            entries.put(root + entry, marker);
            check(JarWatermark.read(entries).equals("project:build-42"));
            rejects(() -> JarWatermark.plan(entries, "new"), "already contains");
            if (root.isEmpty()) continue;
            entries.put(entry, marker);
            check(JarWatermark.read(entries).equals("project:build-42"));
            entries.put(entry, JarWatermark.encode("other"));
            rejects(() -> JarWatermark.read(entries), "Conflicting release watermarks");
            entries.put(entry, new byte[] {0});
            rejects(() -> JarWatermark.read(entries), "Unsupported release watermark");
        }
    }

    private static void jsonReferences() throws IOException {
        String owner = "example/NamedByConfig";
        for (String root : List.of("BOOT-INF/classes/", "WEB-INF/classes/")) {
            String file = root + "application.json";
            var entries = new LinkedHashMap<String, byte[]>();
            entries.put(root + owner + ".class", emptyClass(owner));
            entries.put(root + "example/Internal.class", emptyClass("example/Internal"));
            for (String body : List.of("{\"owner\":\"example.NamedByConfig\"}",
                    "{\"key\":[{\"nested\":\"example\\u002eNamedByConfig\"}]}",
                    "{\"example\\u002eNamedByConfig\":true}")) {
                byte[] data = body.getBytes(StandardCharsets.UTF_8);
                entries.put(file, data);
                rejects(() -> ClassAliasPlan.plan(entries, List.of(Pattern.compile(owner)), 1, false,
                    ApplicationProfile.JAVA), file);
                rejects(() -> ClassPaths.remap(entries, Map.of(owner, "example/A"), ApplicationProfile.JAVA), file);
                var mapped = ClassPaths.remap(entries, Map.of("example/Internal", "example/B"), ApplicationProfile.JAVA);
                check(java.util.Arrays.equals(data, mapped.get(file)));
            }
            for (String invalid : List.of("{", "[true,]", "null null", "[".repeat(129) + "]".repeat(129))) {
                entries.put(file, invalid.getBytes(StandardCharsets.UTF_8));
                rejects(() -> ClassPaths.remap(entries, Map.of(owner, "example/A"), ApplicationProfile.JAVA), file);
            }
        }
    }

    private static void multiRelease() throws IOException {
        var jar = Files.createTempFile("hierarchy-", ".jar");
        try {
            for (boolean enabled : List.of(false, true)) {
                for (String release : List.of("other", "021", "21", "999")) {
                    var entries = new LinkedHashMap<String, byte[]>();
                    String manifest = "Manifest-Version: 1.0\r\n" + (enabled ? "Multi-Release: true\r\n" : "") + "\r\n";
                    entries.put("META-INF/MANIFEST.MF", manifest.getBytes(StandardCharsets.US_ASCII));
                    entries.put("demo/Worker.class", emptyClass("demo/Worker"));
                    entries.put("META-INF/versions/" + release + "/demo/Worker.class", emptyClass("demo/Worker"));
                    entries.put("irrelevant.txt", new byte[] {1});
                    boolean active = enabled && (release.equals("21") || release.equals("999"));
                    check(Protector.versionedClasses(entries).contains("demo/Worker") == active);
                    Archive.write(entries, jar);
                    var hierarchy = Archive.readLibraryClasses(jar);
                    check(!hierarchy.containsKey("irrelevant.txt"));
                    check(Protector.versionedClasses(hierarchy).contains("demo/Worker") == active);
                }
            }
        } finally {
            Files.deleteIfExists(jar);
        }
    }

    private static void manifestHeaders() throws IOException {
        String registered = "demo/Activator";
        String unrelated = "demo/Internal";
        var jar = Files.createTempFile("manifest-fixture-", ".jar");
        try {
            for (String header : List.of("Main-Class", "Start-Class", "Premain-Class", "Agent-Class",
                    "Launcher-Agent-Class", "Bundle-Activator")) {
                String manifest = "Manifest-Version: 1.0\r\n" + header + ": demo.Activator\r\n\r\n";
                var entries = Map.of("META-INF/MANIFEST.MF", manifest.getBytes(StandardCharsets.UTF_8),
                    registered + ".class", emptyClass(registered), unrelated + ".class", emptyClass(unrelated));
                Archive.write(entries, jar);
                check(JarInspection.inspect(jar, ApplicationProfile.JAVA, false).manifestEntryPoints().equals(List.of(header)));
                rejects(() -> ClassPaths.remap(entries, Map.of(registered, "demo/Renamed"), ApplicationProfile.JAVA),
                    "externally registered class");
                rejects(() -> ClassAliasPlan.plan(entries, List.of(Pattern.compile(registered)), 1, false,
                    ApplicationProfile.JAVA), "externally registered class");
                var mapped = ClassPaths.remap(entries, Map.of(unrelated, "demo/Renamed"), ApplicationProfile.JAVA);
                check(mapped.containsKey(registered + ".class") && mapped.containsKey("demo/Renamed.class"));
            }
        } finally {
            Files.deleteIfExists(jar);
        }
    }

    private static byte[] emptyClass(String name) {
        var writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        writer.visitEnd();
        return writer.toByteArray();
    }

    private interface Action { void run() throws IOException; }

    private static void rejects(Action action, String text) throws IOException {
        try {
            action.run();
            throw new AssertionError("Expected rejection for " + text);
        } catch (IOException expected) {
            check(expected.getMessage().contains(text));
        }
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}

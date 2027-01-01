package dev.nativeobfuscator;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

final class ApplicationArchives {
    private static final String BOOT_CLASSES = "BOOT-INF/classes/";
    private static final String WEB_CLASSES = "WEB-INF/classes/";
    private static final String BOOT_LIB = "BOOT-INF/lib/";
    private static final String WEB_LIB = "WEB-INF/lib/";
    private static final String WEB_PROVIDED = "WEB-INF/lib-provided/";
    private static final String BOOT_LOADER = "org/springframework/boot/loader/";

    private ApplicationArchives() {}

    static List<String> resourceLocations(String name) {
        return List.of(name, BOOT_CLASSES + name, WEB_CLASSES + name);
    }

    static boolean bootEntry(String entry) {
        return entry.startsWith(BOOT_CLASSES) || entry.startsWith(BOOT_LIB);
    }

    static boolean webEntry(String entry) {
        return entry.startsWith(WEB_CLASSES) || entry.startsWith(WEB_LIB) || entry.startsWith(WEB_PROVIDED);
    }

    static boolean hasNestedLayout(Set<String> paths) {
        return paths.stream().anyMatch(path -> bootEntry(path) || webEntry(path));
    }

    static NativeLayout nativeLayout(Set<String> paths) throws IOException {
        boolean boot = false;
        boolean web = false;
        for (String path : paths) {
            boot |= bootEntry(path);
            web |= webEntry(path);
        }
        if (boot && web) throw new IOException("Native protection requires one application class directory in a packaged archive");
        return new NativeLayout(boot ? BOOT_CLASSES : web ? WEB_CLASSES : "");
    }

    record NativeLayout(String prefix) {
        boolean packaged() { return !prefix.isEmpty(); }

        String suffix() { return prefix.equals(WEB_CLASSES) ? ".war" : ".jar"; }

        String path(String logical) { return prefix + logical; }

        boolean owns(String entry) {
            return entry.length() > prefix.length() && entry.startsWith(prefix);
        }

        Map<String, byte[]> application(Map<String, byte[]> entries) {
            if (!packaged()) return entries;
            var scoped = new LinkedHashMap<String, byte[]>();
            entries.forEach((entry, bytes) -> {
                if (owns(entry)) scoped.put(entry.substring(prefix.length()), bytes);
            });
            return scoped;
        }

        Map<String, byte[]> assemble(Map<String, byte[]> original, Map<String, byte[]> application) throws IOException {
            if (!packaged()) return application;
            var output = new LinkedHashMap<String, byte[]>();
            original.forEach((entry, bytes) -> {
                if (!owns(entry)) output.put(entry, bytes);
                else {
                    byte[] replacement = application.get(entry.substring(prefix.length()));
                    if (replacement != null) output.put(entry, replacement);
                }
            });
            application.forEach((entry, bytes) -> output.putIfAbsent(path(entry), bytes));
            for (var layer : layerUpdates(original, output.keySet()).entrySet()) output.put(layer.getKey(), layer.getValue());
            return output;
        }

        void verifyOuter(Map<String, byte[]> original, Map<String, byte[]> staged, List<String> errors) throws IOException {
            if (!packaged()) return;
            var layers = layerUpdates(original, staged.keySet());
            for (var entry : original.entrySet()) {
                String name = entry.getKey();
                if (!owns(name) && !Arrays.equals(layers.getOrDefault(name, entry.getValue()), staged.get(name)))
                    errors.add("Packaged entry differs from the original archive: " + entry.getKey());
            }
            for (String entry : staged.keySet()) {
                if (!owns(entry) && !original.containsKey(entry)) errors.add("Unexpected entry outside the application: " + entry);
            }
            if (!nestedLibraries(original).equals(nestedLibraries(staged)))
                errors.add("Nested application library order differs from the input layout");
        }

        private Map<String, byte[]> layerUpdates(Map<String, byte[]> original, Set<String> physical) throws IOException {
            var paths = SpringBootLayers.paths(original);
            if (paths.isEmpty()) return Map.of();
            var added = physical.stream().filter(entry -> owns(entry) && !original.containsKey(entry)).toList();
            if (added.isEmpty()) return Map.of();
            var layers = new LinkedHashMap<String, byte[]>();
            for (String path : paths) layers.put(path, SpringBootLayers.include(original.get(path), prefix, added));
            return layers;
        }
    }

    static String nestedClassPath(String entry) {
        if (entry.startsWith(BOOT_CLASSES)) return entry.substring(BOOT_CLASSES.length());
        if (entry.startsWith(WEB_CLASSES)) return entry.substring(WEB_CLASSES.length());
        return null;
    }

    static boolean nestedLibrary(String entry) {
        return entry.regionMatches(true, entry.length() - 4, ".jar", 0, 4)
            && (entry.startsWith(BOOT_LIB) || entry.startsWith(WEB_LIB) || entry.startsWith(WEB_PROVIDED));
    }

    static List<String> nestedLibraries(Map<String, byte[]> entries) {
        return entries.keySet().stream().filter(ApplicationArchives::nestedLibrary).toList();
    }

    static boolean emptyBootSignatureMarker(String entry, long size, Predicate<String> contains) {
        // Spring Boot emits this empty marker when a nested library is signed.
        return size == 0 && entry.equals("META-INF/BOOT.SF")
            && (contains.test(BOOT_LOADER + "launch/Launcher.class") || contains.test(BOOT_LOADER + "Launcher.class"));
    }
}

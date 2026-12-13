package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class SpringBootLayers {
    private static final Pattern ENTRY = Pattern.compile("(?m)^(  - \")([^\"\\r\\n]+)(\")(?=\\r?$)");

    private SpringBootLayers() {}

    static Set<String> paths(Map<String, byte[]> files) throws IOException {
        var paths = new HashSet<>(Set.of("BOOT-INF/layers.idx", "WEB-INF/layers.idx"));
        var manifest = MultiReleaseArchive.manifest(files);
        if (manifest != null) {
            String configured = manifest.getMainAttributes().getValue("Spring-Boot-Layers-Index");
            if (configured != null) paths.add(configured);
        }
        paths.retainAll(files.keySet());
        return paths;
    }

    static byte[] rename(byte[] bytes, Map<String, String> entries) {
        String source = new String(bytes, StandardCharsets.UTF_8);
        String rewritten = ENTRY.matcher(source).replaceAll(match -> {
            String value = match.group(2);
            return Matcher.quoteReplacement(match.group(1) + entries.getOrDefault(value, value) + match.group(3));
        });
        return source.equals(rewritten) ? bytes : rewritten.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] include(byte[] bytes, String applicationRoot, List<String> added) {
        String source = new String(bytes, StandardCharsets.UTF_8);
        var matcher = ENTRY.matcher(source);
        var assigned = new HashSet<String>();
        int applicationEntry = -1;
        int lastEntry = -1;
        while (matcher.find()) {
            String path = matcher.group(2);
            assigned.add(path);
            lastEntry = matcher.end();
            if (applicationEntry < 0 && path.startsWith(applicationRoot)) applicationEntry = lastEntry;
        }
        int location = applicationEntry >= 0 ? applicationEntry : lastEntry;
        if (location < 0) return bytes;
        String newline = source.startsWith("\r\n", location) ? "\r\n" : "\n";
        var additions = new StringBuilder();
        for (String path : added) {
            if (!covered(assigned, path)) additions.append(newline).append("  - \"").append(path).append('"');
        }
        return additions.isEmpty() ? bytes
            : (source.substring(0, location) + additions + source.substring(location)).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] remove(byte[] bytes, Set<String> removed) {
        String source = new String(bytes, StandardCharsets.UTF_8);
        var matcher = ENTRY.matcher(source);
        var updated = new StringBuilder();
        int cursor = 0;
        while (matcher.find()) {
            if (!removed.contains(matcher.group(2))) continue;
            updated.append(source, cursor, matcher.start());
            cursor = matcher.end();
            if (source.startsWith("\r\n", cursor)) cursor += 2;
            else if (source.startsWith("\n", cursor)) cursor++;
        }
        return cursor == 0 ? bytes : updated.append(source, cursor, source.length()).toString().getBytes(StandardCharsets.UTF_8);
    }

    private static boolean covered(Set<String> entries, String path) {
        if (entries.contains(path)) return true;
        for (int end = path.indexOf('/'); end >= 0; end = path.indexOf('/', end + 1)) {
            if (entries.contains(path.substring(0, end + 1))) return true;
        }
        return false;
    }
}

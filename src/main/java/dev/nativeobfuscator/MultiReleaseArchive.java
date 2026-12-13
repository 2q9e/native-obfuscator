package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

final class MultiReleaseArchive {
    private static final String PREFIX = "META-INF/versions/";

    private MultiReleaseArchive() {}

    record Versioned(int release, String path) {}
    record Projection(int javaRelease, int selectedVersionedEntries, Archive.WrittenJar artifact) {}

    static Manifest manifest(Map<String, byte[]> entries) throws IOException {
        byte[] bytes = entries.get(JarFile.MANIFEST_NAME);
        return bytes == null ? null : new Manifest(new ByteArrayInputStream(bytes));
    }

    static boolean enabled(Manifest manifest) {
        return manifest != null && "true".equalsIgnoreCase(
            manifest.getMainAttributes().getValue(Attributes.Name.MULTI_RELEASE));
    }

    static String logicalPath(String entry, boolean multiRelease) {
        if (!entry.startsWith(PREFIX)) return entry;
        var version = multiRelease ? versioned(entry) : null;
        return version == null ? null : version.path();
    }

    static Versioned versioned(String entry) {
        if (!entry.startsWith(PREFIX)) return null;
        int slash = entry.indexOf('/', PREFIX.length());
        if (slash < 0 || slash == entry.length() - 1) return null;
        String number = entry.substring(PREFIX.length(), slash);
        if (number.isEmpty() || number.length() > 10 || number.charAt(0) == '0') return null;
        long release = 0;
        for (int i = 0; i < number.length(); i++) {
            char digit = number.charAt(i);
            if (digit < '0' || digit > '9') return null;
            release = release * 10 + digit - '0';
        }
        if (release < 9 || release > Integer.MAX_VALUE) return null;
        String path = entry.substring(slash + 1);
        if (path.startsWith("META-INF/") || path.endsWith("/")) return null;
        return new Versioned((int) release, path);
    }

    static Projection project(Path input, Path output, int release) throws IOException {
        if (release < 8) throw new IllegalArgumentException("--java-release must be at least 8");
        if (input.equals(output) || Files.exists(output) && Files.isSameFile(input, output))
            throw new IllegalArgumentException("Input and output must be distinct files");
        var archive = Archive.readWithLayout(input);
        var manifest = manifest(archive.entries());
        if (!enabled(manifest)) throw new IOException("Input JAR does not declare Multi-Release: true");
        var projected = new LinkedHashMap<String, byte[]>();
        var sources = new LinkedHashMap<String, String>();
        var versions = new HashMap<String, Integer>();
        for (var entry : archive.entries().entrySet()) {
            String name = entry.getKey();
            if (name.startsWith(PREFIX)) continue;
            projected.put(name, entry.getValue());
            sources.put(name, name);
        }
        for (var entry : archive.entries().entrySet()) {
            var version = versioned(entry.getKey());
            if (version == null || version.release() > release
                    || version.release() <= versions.getOrDefault(version.path(), 0)) continue;
            projected.put(version.path(), entry.getValue());
            sources.put(version.path(), entry.getKey());
            versions.put(version.path(), version.release());
        }
        manifest.getMainAttributes().remove(Attributes.Name.MULTI_RELEASE);
        manifest.getEntries().keySet().removeIf(name -> name.startsWith(PREFIX));
        var bytes = new ByteArrayOutputStream();
        manifest.write(bytes);
        projected.put(JarFile.MANIFEST_NAME, bytes.toByteArray());
        var stored = new LinkedHashSet<String>();
        var unpackComments = new LinkedHashMap<String, String>();
        sources.forEach((path, source) -> {
            if (archive.layout().storedNestedJars().contains(source)) stored.add(path);
            String comment = archive.layout().unpackComments().get(source);
            if (comment != null) unpackComments.put(path, comment);
        });
        return new Projection(release, versions.size(),
            Archive.write(projected, output, true, new Archive.Layout(stored, unpackComments)));
    }
}

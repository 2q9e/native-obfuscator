package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

final class NativeBundle {
    static final String NAME = "libraries.zip";
    private static final int LIMIT = 128 * 1024 * 1024;

    private NativeBundle() {}

    static byte[] write(Map<NativeTarget, byte[]> libraries) throws IOException {
        long size = libraries.values().stream().mapToLong(bytes -> bytes.length).sum();
        Archive.checkExpandedSize(NAME, size + 4096, 0);
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            for (var target : NativeTarget.values()) {
                byte[] binary = libraries.get(target);
                if (binary == null) continue;
                var entry = new ZipEntry(path(target));
                entry.setTimeLocal(java.time.LocalDateTime.of(1980, 1, 2, 0, 0));
                // Let the enclosing JAR compress the bundle once.
                entry.setMethod(ZipEntry.STORED);
                entry.setSize(binary.length);
                var crc = new CRC32();
                crc.update(binary);
                entry.setCrc(crc.getValue());
                zip.putNextEntry(entry);
                zip.write(binary);
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    static Map<String, byte[]> read(byte[] bundle) throws IOException {
        var libraries = new LinkedHashMap<String, byte[]>();
        var valid = java.util.Arrays.stream(NativeTarget.values()).map(NativeBundle::path)
            .collect(java.util.stream.Collectors.toUnmodifiableSet());
        int remaining = LIMIT;
        try (var zip = new ZipInputStream(new ByteArrayInputStream(bundle), StandardCharsets.UTF_8)) {
            for (ZipEntry entry; (entry = zip.getNextEntry()) != null;) {
                String name = entry.getName();
                long size = entry.getSize();
                if (entry.getMethod() != ZipEntry.STORED || !valid.contains(name) || libraries.containsKey(name)
                    || size <= 0 || size > remaining)
                    throw new IOException("Invalid native bundle entry " + name);
                byte[] data = zip.readNBytes((int) size + 1);
                if (data.length != size) throw new IOException("Invalid native bundle entry size " + name);
                remaining -= data.length;
                libraries.put(name, data);
            }
        } catch (IllegalArgumentException malformed) {
            throw new IOException("Invalid native bundle entry encoding", malformed);
        }
        if (libraries.isEmpty()) throw new IOException("Native bundle is empty");
        return libraries;
    }

    private static String path(NativeTarget target) {
        return target.key + "/" + target.file;
    }
}

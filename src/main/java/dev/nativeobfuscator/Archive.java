package dev.nativeobfuscator;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

final class Archive {
    private static final int ENTRY_LIMIT = 128 * 1024 * 1024;
    private static final long TOTAL_LIMIT = 384L * 1024 * 1024;
    private static final int ENTRY_COUNT_LIMIT = 30_000;
    private static final int ZIP_NAME_LIMIT = 0xffff;
    private static final int ZIP_BUFFER_SIZE = 64 * 1024;
    // Fixed local timestamp for every written entry, so output archives are byte-for-byte reproducible.
    // 1980-01-01 midnight is a special DOS value that OpenJDK (JDK 21, 25) converts through the system
    // default time zone, writing a zone-dependent extended-timestamp extra field; 1980-01-02 stays inside
    // the ordinary DOS range and writes no such field, so the bytes no longer vary by build-agent zone.
    // Shared with NativeBundle's inner writer (#11).
    static final LocalDateTime FIXED_ENTRY_TIME = LocalDateTime.of(1980, 1, 2, 0, 0);
    private static final Pattern SIGNED_ENTRY = Pattern.compile("META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)");
    // The writer emits each name twice. Allow for DEFLATE expansion, ZIP64 records and timestamps.
    static final long FILE_SIZE_LIMIT = TOTAL_LIMIT + TOTAL_LIMIT / 100
        + ENTRY_COUNT_LIMIT * (2L * ZIP_NAME_LIMIT + 256) + 1024;

    private Archive() {}

    @FunctionalInterface
    interface EntryCheck {
        void accept(String name, long expandedBytes) throws IOException;
    }

    record Layout(Set<String> storedNestedJars, Map<String, String> unpackComments) {
        private static final Layout EMPTY = new Layout(Set.of(), Map.of());
    }

    record ReadJar(Map<String, byte[]> entries, Layout layout) {}

    static Map<String, byte[]> read(Path path) throws IOException {
        return readWithLayout(path).entries();
    }

    static Map<String, byte[]> readLibrary(Path path) throws IOException {
        return read(path, (name, size) -> {}, false, false).entries();
    }

    static Map<String, byte[]> readLibraryClasses(Path path) throws IOException {
        return read(path, (name, size) -> {}, false, true).entries();
    }

    static ReadJar readWithLayout(Path path) throws IOException {
        return readWithLayout(path, (name, size) -> {});
    }

    static ReadJar readWithLayout(Path path, EntryCheck additionalCheck) throws IOException {
        return read(path, additionalCheck, true, false);
    }

    private static ReadJar read(Path path, EntryCheck additionalCheck, boolean rejectSigned, boolean classesOnly)
            throws IOException {
        checkFileSize(Files.size(path));
        var files = new LinkedHashMap<String, byte[]>();
        var storedNestedJars = new LinkedHashSet<String>();
        var unpackComments = new LinkedHashMap<String, String>();
        var seen = classesOnly ? new HashSet<String>() : null;
        byte[] scratch = classesOnly ? new byte[ZIP_BUFFER_SIZE] : null;
        var crc = new CRC32();
        long total = 0;
        try (var zip = new ZipFile(path.toFile())) {
            checkEntryCount(zip.size(), 0);
            var all = zip.entries();
            while (all.hasMoreElements()) {
                ZipEntry entry = all.nextElement();
                String name = entry.getName();
                checkName(name);
                if (classesOnly ? !seen.add(name) : files.containsKey(name))
                    throw new IOException("Duplicate JAR entry " + name);
                if (rejectSigned && SIGNED_ENTRY.matcher(name.toUpperCase(Locale.ROOT)).matches()
                        && !ApplicationArchives.emptyBootSignatureMarker(name, entry.getSize(), pathName -> zip.getEntry(pathName) != null))
                    throw new IOException("Signed input JAR must be supplied before signing: " + name);
                checkExpandedSize(name, entry.getSize(), total);
                additionalCheck.accept(name, entry.getSize());
                try (var input = zip.getInputStream(entry)) {
                    int size = (int) entry.getSize();
                    // Honor the hierarchy library's own Multi-Release declaration.
                    boolean discard = classesOnly && !name.endsWith(".class")
                        && !name.equals(java.util.jar.JarFile.MANIFEST_NAME);
                    crc.reset();
                    byte[] data = null;
                    if (discard) {
                        checksumEntry(input, name, size, scratch, crc);
                    } else {
                        data = readEntry(input, name, size);
                        crc.update(data);
                    }
                    if (crc.getValue() != entry.getCrc()) throw new IOException("Entry CRC mismatch: " + name);
                    total += size;
                    if (!discard) {
                        files.put(name, data);
                        if (name.regionMatches(true, name.length() - 4, ".jar", 0, 4)) {
                            if (entry.getMethod() == ZipEntry.STORED) storedNestedJars.add(name);
                            String comment = entry.getComment();
                            if (comment != null && (comment.equals("UNPACK") || comment.startsWith("UNPACK:")))
                                unpackComments.put(name, comment);
                        }
                    }
                }
            }
        }
        return new ReadJar(files, new Layout(Set.copyOf(storedNestedJars), Map.copyOf(unpackComments)));
    }

    private static void checksumEntry(InputStream input, String name, int size, byte[] scratch, CRC32 crc)
            throws IOException {
        for (int remaining = size; remaining > 0;) {
            int chunk = Math.min(remaining, scratch.length);
            if (input.readNBytes(scratch, 0, chunk) != chunk)
                throw new IOException("Invalid expanded entry size: " + name);
            crc.update(scratch, 0, chunk);
            remaining -= chunk;
        }
        if (input.read() != -1) throw new IOException("Invalid expanded entry size: " + name);
    }

    private static byte[] readEntry(InputStream input, String name, int size) throws IOException {
        if (size <= ZIP_BUFFER_SIZE) {
            byte[] data = new byte[size];
            if (input.readNBytes(data, 0, size) == size && input.read() == -1) return data;
        } else {
            // Grow with the input so a false size in a JAR header cannot force a large allocation.
            byte[] data = input.readNBytes(size + 1);
            if (data.length == size) return data;
        }
        throw new IOException("Invalid expanded entry size: " + name);
    }

    static void checkName(String name) throws IOException {
        if (name == null || name.isEmpty() || name.length() > ZIP_NAME_LIMIT)
            throw new IOException("Unsafe JAR entry name");
        int end = name.endsWith("/") ? name.length() - 1 : name.length();
        int start = 0;
        for (int i = 0; i < end; i++) {
            char c = name.charAt(i);
            if (c == '/') {
                checkComponent(name, start, i);
                start = i + 1;
            } else if (c == '\\' || c == ':' || Character.isISOControl(c)) {
                throw new IOException("Unsafe JAR entry name");
            }
        }
        checkComponent(name, start, end);
    }

    private static void checkComponent(String name, int start, int end) throws IOException {
        int length = end - start;
        if (length == 0 || (length <= 2 && name.charAt(start) == '.' && (length == 1 || name.charAt(start + 1) == '.')))
            throw new IOException("Unsafe JAR entry name");
    }

    static void checkEntryCount(int existing, int additional) throws IOException {
        if (additional > ENTRY_COUNT_LIMIT - existing) throw new IOException("JAR contains too many entries");
    }

    static void checkExpandedSize(String name, long size, long total) throws IOException {
        if (size < 0 || size > ENTRY_LIMIT || size > TOTAL_LIMIT - total)
            throw new IOException("Entry or expanded archive exceeds size limit: " + name);
    }

    private static void checkNameEncoding(String name) throws IOException {
        int ascii = 0;
        while (ascii < name.length() && name.charAt(ascii) <= 0x7f) ascii++;
        if (ascii == name.length()) return;
        try {
            if (StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(name)).remaining() > ZIP_NAME_LIMIT)
                throw new IOException("JAR entry name exceeds ZIP size limit");
        } catch (CharacterCodingException failure) {
            throw new IOException("Invalid UTF-8 in JAR entry name", failure);
        }
    }

    static void preflight(Map<String, byte[]> files, long additionalBytes, int additionalEntries) throws IOException {
        if (additionalBytes < 0 || additionalEntries < 0) throw new IllegalArgumentException("Negative archive reservation");
        checkEntryCount(files.size(), additionalEntries);
        if (additionalBytes > TOTAL_LIMIT) throw new IOException("Expanded archive exceeds size limit");
        long total = additionalBytes;
        for (var file : files.entrySet()) {
            String name = file.getKey();
            checkName(name);
            checkNameEncoding(name);
            byte[] data = file.getValue();
            if (data == null) throw new IOException("Missing data for JAR entry: " + name);
            checkExpandedSize(name, data.length, total);
            total += data.length;
        }
    }

    static void checkFileSize(long size) throws IOException {
        if (size > FILE_SIZE_LIMIT) throw new IOException("JAR exceeds on-disk size limit");
    }

    record WrittenJar(long bytes, String sha256) {}

    static void write(Map<String, byte[]> files, Path output) throws IOException {
        write(files, output, false);
    }

    static WrittenJar write(Map<String, byte[]> files, Path output, boolean recordDigest) throws IOException {
        return write(files, output, recordDigest, Layout.EMPTY);
    }

    static WrittenJar write(Map<String, byte[]> files, Path output, boolean recordDigest,
                            Layout layout) throws IOException {
        preflight(files, 0, 0);
        Path absolute = output.toAbsolutePath().normalize();
        Path temporary = Files.createTempFile(absolute.getParent(), ".native-obfuscator-", ".jar");
        try {
            MessageDigest digest = recordDigest ? sha256() : null;
            try (var fileStream = Files.newOutputStream(temporary);
                 var zip = new ZipOutputStream(new BufferedOutputStream(
                     digest == null ? fileStream : new DigestOutputStream(fileStream, digest), ZIP_BUFFER_SIZE))) {
                for (var file : files.entrySet()) {
                    ZipEntry entry = new ZipEntry(file.getKey());
                    entry.setTimeLocal(FIXED_ENTRY_TIME);
                    byte[] data = file.getValue();
                    if (layout.storedNestedJars().contains(file.getKey())) {
                        var crc = new CRC32();
                        crc.update(data);
                        entry.setMethod(ZipEntry.STORED);
                        entry.setSize(data.length);
                        entry.setCrc(crc.getValue());
                    }
                    String comment = layout.unpackComments().get(file.getKey());
                    if (comment != null) entry.setComment(comment);
                    zip.putNextEntry(entry);
                    zip.write(data);
                    zip.closeEntry();
                }
            }
            long bytes = Files.size(temporary);
            checkFileSize(bytes);
            Files.move(temporary, absolute, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            return new WrittenJar(bytes, digest == null ? null : HexFormat.of().formatHex(digest.digest()));
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }
}

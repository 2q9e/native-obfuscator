package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Pattern;

final class JarWatermark {
    static final String ENTRY = "META-INF/native-obfuscator-watermark.txt";
    private static final String HEADER = "native-obfuscator-watermark-v1\n";
    private static final int MAX_ID_BYTES = 128;
    static final int MAX_RESOURCE_BYTES = HEADER.length() + MAX_ID_BYTES + 1;
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0," + (MAX_ID_BYTES - 1) + "}");

    private JarWatermark() {}

    static byte[] plan(Map<String, byte[]> entries, String value) throws IOException {
        if (value == null) return null;
        if (ApplicationArchives.resourceLocations(ENTRY).stream().anyMatch(entries::containsKey))
            throw new IOException("Input already contains a release watermark");
        return encode(value);
    }

    static byte[] encode(String value) throws IOException {
        return (HEADER + checkId(value) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    static String read(Map<String, byte[]> entries) throws IOException {
        String id = null;
        for (String path : ApplicationArchives.resourceLocations(ENTRY)) {
            if (!entries.containsKey(path)) continue;
            String candidate = decode(entries.get(path));
            if (id != null && !id.equals(candidate)) throw new IOException("Conflicting release watermarks");
            id = candidate;
        }
        if (id == null) throw new IOException("Missing release watermark");
        return id;
    }

    static String decode(byte[] bytes) throws IOException {
        if (bytes == null) throw new IOException("Missing release watermark");
        if (bytes.length > MAX_RESOURCE_BYTES) throw new IOException("Release watermark exceeds the size limit");
        String record;
        try {
            record = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException invalid) {
            throw new IOException("Invalid UTF-8 release watermark", invalid);
        }
        if (!record.startsWith(HEADER)) throw new IOException("Unsupported release watermark format");
        if (record.length() < HEADER.length() + 2 || !record.endsWith("\n"))
            throw new IOException("Invalid release watermark record");
        return checkId(record.substring(HEADER.length(), record.length() - 1));
    }

    private static String checkId(String value) throws IOException {
        if (value == null || value.length() > MAX_ID_BYTES || !ID.matcher(value).matches())
            throw new IOException("Watermark ID must be 1 to 128 characters, start with an ASCII letter or digit, "
                + "and contain only ASCII letters, digits, dots, underscores, colons, and hyphens");
        return value;
    }
}

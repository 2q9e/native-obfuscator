package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TimeZone;

/**
 * The outer JAR writer must produce byte-for-byte identical archives regardless of the build agent's
 * default time zone. 1980-01-01 is a DOS special value OpenJDK converts through the default zone; the
 * writer now uses 1980-01-02, which writes no zone-dependent extra field (#11).
 */
public final class ArchiveTimeZoneTest {
    public static void main(String[] args) throws Exception {
        TimeZone original = TimeZone.getDefault();
        try {
            var files = new LinkedHashMap<String, byte[]>();
            files.put("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            files.put("demo/A.class", new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE});
            files.put("demo/data.txt", "A".getBytes(StandardCharsets.UTF_8));

            byte[] utc = writeUnder("UTC", files);
            byte[] newYork = writeUnder("America/New_York", files);

            check(Arrays.equals(utc, newYork),
                "archive bytes must not depend on the default time zone (UTC " + utc.length
                    + " vs America/New_York " + newYork.length + ")");

            // The uncompressed entry contents are preserved.
            Path readable = Files.createTempFile("tz-read-", ".jar");
            Files.write(readable, utc);
            readable.toFile().deleteOnExit();
            var roundTrip = Archive.readLibrary(readable);
            for (var entry : files.entrySet())
                check(Arrays.equals(entry.getValue(), roundTrip.get(entry.getKey())),
                    "entry contents changed for " + entry.getKey());

            // Lock the fixed timestamp to a safe DOS value.
            check(Archive.FIXED_ENTRY_TIME.getYear() == 1980 && Archive.FIXED_ENTRY_TIME.getDayOfYear() == 2,
                "fixed entry time should be 1980-01-02, saw " + Archive.FIXED_ENTRY_TIME);

            System.out.println("ArchiveTimeZoneTest OK");
        } finally {
            TimeZone.setDefault(original);
        }
    }

    private static byte[] writeUnder(String zone, Map<String, byte[]> files) throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        Path output = Files.createTempFile("tz-" + zone.replace('/', '-') + "-", ".jar");
        Files.deleteIfExists(output);
        Archive.write(new LinkedHashMap<>(files), output, false);
        output.toFile().deleteOnExit();
        return Files.readAllBytes(output);
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

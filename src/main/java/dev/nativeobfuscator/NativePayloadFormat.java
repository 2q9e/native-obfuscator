package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Archive contracts, independent of target count and separate/bundle layout.
 * Both v1 layouts identify the original image with its SHA-256 sidecar.
 * Encrypted v1 also carries a per-target MAC over stored bytes, a bootstrap
 * library and a component-wide seed resource. These versions describe the
 * packaging, not the underlying algorithms. Existing wire names stay unchanged.
 */
enum NativePayloadFormat {
    IMAGE_V1, ENCRYPTED_V1;

    private static final Pattern RESOURCE = Pattern.compile("META-INF/(Runtime[0-9a-f]{32})/(.+)");

    static NativePayloadFormat forBuild(Long payloadSeed) {
        return payloadSeed == null ? IMAGE_V1 : ENCRYPTED_V1;
    }

    static byte[] imageChecksum(byte[] image) {
        return HexFormat.of().formatHex(Archive.sha256().digest(image)).getBytes(StandardCharsets.US_ASCII);
    }

    static void requireImages(Set<String> names) throws IOException {
        // Reject even an incomplete envelope. The ordinary readers must still check
        // the image, exports, checksums, bindings and the complete resource set.
        for (String name : names) {
            var match = RESOURCE.matcher(name);
            if (!match.matches()) continue;
            String relative = match.group(2);
            if (relative.endsWith(".mac") || relative.endsWith("/" + BootstrapStub.BINARY_WINDOWS)
                    || relative.endsWith("/" + BootstrapStub.BINARY_LINUX)
                    || relative.endsWith("/" + BootstrapStub.BINARY_MACOS)
                    || relative.equals(PayloadCipher.seedResourceName(match.group(1))))
                throw new IOException("Encrypted native payloads are not supported by staged verification"
                    + " or native archive operations. Use a plain native image for this command.");
        }
    }
}

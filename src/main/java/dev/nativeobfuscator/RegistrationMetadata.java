package dev.nativeobfuscator;

import dev.nativeobfuscator.runtime.NativeRuntime;
import dev.nativeobfuscator.translate.NativeStrings;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

final class RegistrationMetadata {
    // A plain registration starts with a nonzero, two-byte method name length.
    private static final byte[] MASKED_HEADER = {0, 0, 1};

    record Method(String name, String descriptor) {}
    record Resource(byte[] bytes, String keyWords) {}

    private RegistrationMetadata() {}

    static Resource encode(List<Method> methods, String runtimeId, int index, Long seed) throws IOException {
        if (methods.isEmpty()) throw new IOException("No methods are registered");
        int prefix = seed == null ? 0 : MASKED_HEADER.length;
        var bytes = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(bytes)) {
            for (Method method : methods) {
                out.writeUTF(method.name());
                out.writeByte(0);
                out.writeUTF(method.descriptor());
                out.writeByte(0);
                if (bytes.size() > NativeRuntime.MAX_REGISTRATION_BYTES - prefix)
                    throw new IOException("Native registration metadata exceeds size limit");
            }
        }
        byte[] plain = bytes.toByteArray();
        if (seed == null) return new Resource(plain, null);
        var masked = NativeStrings.registration(plain, runtimeId, index, seed);
        bytes.reset();
        bytes.writeBytes(MASKED_HEADER);
        bytes.writeBytes(masked.bytes());
        return new Resource(bytes.toByteArray(), masked.keyWords());
    }

    static boolean isMasked(byte[] metadata) {
        return metadata.length >= MASKED_HEADER.length
            && Arrays.equals(metadata, 0, MASKED_HEADER.length, MASKED_HEADER, 0, MASKED_HEADER.length);
    }

    static String readMaskedInC() {
        return """
            size_t length = (size_t)(*env)->GetArrayLength(env, metadata);
            if (length <= %d) return JNI_ERR;
            unsigned char *data = malloc(length);
            if (data == NULL) return JNI_ERR;
            (*env)->GetByteArrayRegion(env, metadata, 0, (jsize)length, (jbyte *)data);
            if ((*env)->ExceptionCheck(env) || memcmp(data, (const unsigned char[]){%s}, %d) != 0) {
                free(data);
                return JNI_ERR;
            }
            unsigned char *cursor = data + %d;
            uint32_t state[16];
            uint32_t block[16];
            chacha_init(state, key);
            for (size_t offset = %d; offset < length;) {
                chacha_block(state, block);
                state[12]++;
                for (int i = 0; i < 64 && offset < length; i++, offset++)
                    data[offset] ^= (unsigned char)(block[i / 4] >> (8 * (i %% 4)));
            }
            chacha_clear(block, sizeof block);
            chacha_clear(state, sizeof state);
            """.formatted(MASKED_HEADER.length, HexFormat.ofDelimiter(", ").withPrefix("0x").formatHex(MASKED_HEADER),
                MASKED_HEADER.length, MASKED_HEADER.length, MASKED_HEADER.length);
    }
}

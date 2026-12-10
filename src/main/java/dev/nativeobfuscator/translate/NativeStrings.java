package dev.nativeobfuscator.translate;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.StringJoiner;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encrypts native string literals and registration data before generating C. */
public final class NativeStrings {
    // A class-file CONSTANT_Utf8 payload is at most 65,535 bytes.
    private static final int MAX_UNITS = 65_535;

    public static final String SHARE_RESOURCE = "string-material.bin";
    public static final int SHARE_BYTES = 32;

    private NativeStrings() {}

    /** Deterministic archive-side share. The native library contains the other share. */
    public static byte[] archiveShare(String runtimeId, long seed) {
        return material("archive-share/v1", runtimeId, "", 0, seed, new byte[0]).key();
    }

    record Encoded(String declaration, String call) {}
    record Material(byte[] key, byte[] nonce) {}
    public record Registration(byte[] bytes, String keyWords) {}

    static Encoded encode(String text, String method, String symbol, int instructionIndex, long seed, byte[] share) {
        if (text.length() > MAX_UNITS) throw new IllegalArgumentException("Invalid class-file string length");
        byte[] plain = utf16(text);
        var material = material(method, symbol, instructionIndex, seed, plain);
        byte[] cipher = crypt(material.key(), material.nonce(), plain);
        var bytes = new StringBuilder();
        for (int i = 0; i < cipher.length; i++) {
            if (i != 0) bytes.append(i % 16 == 0 ? ",\n        " : ", ");
            bytes.append(cipher[i] & 0xff);
        }
        if (cipher.length == 0) bytes.append('0');
        String declaration = "static const volatile unsigned char masked[] = {" + bytes + "};"
            + " static const volatile uint32_t masked_words[] = {" + keyWords(material, share) + "};";
        String call = "masked_string(env, masked, " + plain.length + ", masked_words, &string_intern)";
        return new Encoded(declaration, call);
    }

    static Material material(String method, String symbol, int instructionIndex, long seed, byte[] plain) {
        return material("native-string/v2", method, symbol, instructionIndex, seed, plain);
    }

    public static Registration registration(byte[] plain, String runtimeId, int index, long seed) {
        var material = material("registration/v1", runtimeId, "", index, seed, plain);
        return new Registration(crypt(material.key(), material.nonce(), plain), keyWords(material, archiveShare(runtimeId, seed)));
    }

    private static Material material(String domain, String method, String symbol, int instructionIndex,
                                     long seed, byte[] plain) {
        try {
            var digest = MessageDigest.getInstance("SHA-512");
            digest.update(("native-obfuscator/" + domain + "\0").getBytes(StandardCharsets.US_ASCII));
            digest.update(ByteBuffer.allocate(12).putLong(seed).putInt(instructionIndex).array());
            update(digest, utf16(method));
            update(digest, utf16(symbol));
            update(digest, plain);
            byte[] bytes = digest.digest();
            return new Material(Arrays.copyOf(bytes, 32), Arrays.copyOfRange(bytes, 32, 44));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static String keyWords(Material material, byte[] share) {
        var words = new StringJoiner(", ");
        for (int i = 0; i < 8; i++) {
            int concealed = word(material.key(), i) ^ (share == null ? 0 : word(share, i));
            words.add(Integer.toUnsignedString(concealed));
        }
        for (int i = 0; i < 3; i++) words.add(Integer.toUnsignedString(word(material.nonce(), i)));
        return words.toString();
    }

    private static void update(MessageDigest digest, byte[] bytes) {
        digest.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
        digest.update(bytes);
    }

    private static byte[] utf16(String text) {
        // Charset encoders can replace unpaired surrogates. Preserve every code unit.
        var bytes = ByteBuffer.allocate(text.length() * 2);
        for (int i = 0; i < text.length(); i++) bytes.putChar(text.charAt(i));
        return bytes.array();
    }

    static byte[] crypt(byte[] key, byte[] nonce, byte[] plain) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new ChaCha20ParameterSpec(nonce, 1));
            return cipher.doFinal(plain);
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("ChaCha20 encryption failed", failure);
        }
    }

    private static int word(byte[] bytes, int index) {
        int offset = 4 * index;
        return (bytes[offset] & 0xff) | (bytes[offset + 1] & 0xff) << 8
            | (bytes[offset + 2] & 0xff) << 16 | (bytes[offset + 3] & 0xff) << 24;
    }

    static String support() {
        return """
            static uint32_t chacha_rotate(uint32_t value, int count) {
                return (value << count) | (value >> (32 - count));
            }

            static void chacha_quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
                *a += *b; *d ^= *a; *d = chacha_rotate(*d, 16);
                *c += *d; *b ^= *c; *b = chacha_rotate(*b, 12);
                *a += *b; *d ^= *a; *d = chacha_rotate(*d, 8);
                *c += *d; *b ^= *c; *b = chacha_rotate(*b, 7);
            }

            static void chacha_block(const uint32_t input[16], uint32_t output[16]) {
                for (int i = 0; i < 16; i++) output[i] = input[i];
                for (int round = 0; round < 10; round++) {
                    chacha_quarter(&output[0], &output[4], &output[8], &output[12]);
                    chacha_quarter(&output[1], &output[5], &output[9], &output[13]);
                    chacha_quarter(&output[2], &output[6], &output[10], &output[14]);
                    chacha_quarter(&output[3], &output[7], &output[11], &output[15]);
                    chacha_quarter(&output[0], &output[5], &output[10], &output[15]);
                    chacha_quarter(&output[1], &output[6], &output[11], &output[12]);
                    chacha_quarter(&output[2], &output[7], &output[8], &output[13]);
                    chacha_quarter(&output[3], &output[4], &output[9], &output[14]);
                }
                for (int i = 0; i < 16; i++) output[i] += input[i];
            }

            static volatile uint32_t chacha_archive_share[8];

            static void chacha_clear(void *buffer, size_t size) {
                volatile unsigned char *bytes = buffer;
                while (size != 0) bytes[--size] = 0;
            }

            static void chacha_init(uint32_t state[16], const volatile uint32_t *params) {
                state[0] = UINT32_C(0x61707865);
                state[1] = UINT32_C(0x3320646e);
                state[2] = UINT32_C(0x79622d32);
                state[3] = UINT32_C(0x6b206574);
                for (int i = 0; i < 8; i++) state[4 + i] = params[i] ^ chacha_archive_share[i];
                state[12] = UINT32_C(1);
                for (int i = 0; i < 3; i++) state[13 + i] = params[8 + i];
            }

            static void decode_string(const volatile unsigned char *cipher, jsize length,
                                      const volatile uint32_t *params, jchar *units) {
                uint32_t state[16];
                uint32_t block[16];
                chacha_init(state, params);
                for (jsize offset = 0; offset < length;) {
                    chacha_block(state, block);
                    state[12]++;
                    for (int i = 0; i < 32 && offset < length; i++, offset++) {
                        uint32_t pair = block[i / 2] >> (16 * (i %% 2));
                        uint32_t high = cipher[2 * offset] ^ (pair & UINT32_C(255));
                        uint32_t low = cipher[2 * offset + 1] ^ ((pair >> 8) & UINT32_C(255));
                        units[offset] = (jchar)((high << 8) | low);
                    }
                }
                chacha_clear(block, sizeof block);
                chacha_clear(state, sizeof state);
            }

            static jobject masked_string(JNIEnv *env, const volatile unsigned char *cipher, jsize bytes,
                                         const volatile uint32_t *params, jmethodID *intern) {
                if (bytes < 0 || bytes > %d || (bytes & 1) != 0) {
                    jclass error = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
                    if (error != NULL) {
                        (*env)->ThrowNew(env, error, "Invalid native string length");
                        (*env)->DeleteLocalRef(env, error);
                    }
                    return NULL;
                }
                if ((*env)->PushLocalFrame(env, 2) < 0) return NULL;
                jchar small[128];
                jsize length = bytes / 2;
                jchar *units = length <= 128 ? small : malloc((size_t)length * sizeof *units);
                if (units == NULL) {
                    jclass error = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
                    if (error != NULL) (*env)->ThrowNew(env, error, "Native string buffer");
                    return (*env)->PopLocalFrame(env, NULL);
                }
                if (length != 0) decode_string(cipher, length, params, units);
                jstring string = (*env)->NewString(env, units, length);
                // JNI no longer needs the input buffer once NewString returns.
                // Volatile stores keep the wipe from being optimized away before free or return.
                chacha_clear(units, (size_t)length * sizeof *units);
                if (units != small) free(units);
                if (string == NULL || (*env)->ExceptionCheck(env))
                    return (*env)->PopLocalFrame(env, NULL);

                if (*intern == NULL) {
                    jclass type = (*env)->GetObjectClass(env, string);
                    if (type == NULL || (*env)->ExceptionCheck(env))
                        return (*env)->PopLocalFrame(env, NULL);
                    jmethodID method = (*env)->GetMethodID(env, type, "intern", "()Ljava/lang/String;");
                    if (method == NULL || (*env)->ExceptionCheck(env))
                        return (*env)->PopLocalFrame(env, NULL);
                    (*env)->DeleteLocalRef(env, type);
                    *intern = method;
                }
                jobject interned = (*env)->CallObjectMethodA(env, string, *intern, NULL);
                if ((*env)->ExceptionCheck(env)) interned = NULL;
                return (*env)->PopLocalFrame(env, interned);
            }

            """.formatted(MAX_UNITS * 2);
    }
}

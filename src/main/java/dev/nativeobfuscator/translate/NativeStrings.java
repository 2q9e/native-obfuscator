package dev.nativeobfuscator.translate;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Encrypts short UTF-16 string loads with a per-site ChaCha20 keystream before the generated C is compiled. */
final class NativeStrings {
    private static final int MAX_UNITS = 512;

    private NativeStrings() {}

    static boolean eligible(String value) {
        return !value.isEmpty() && value.length() <= MAX_UNITS;
    }

    record Encoded(String declaration, String call) {}

    static Encoded encode(String text, int instructionIndex, int methodKey, long seed) {
        byte[] key = digest("native-obfuscator/string-key", seed, methodKey, instructionIndex);
        byte[] nonce = digest("native-obfuscator/string-nonce", seed, methodKey, instructionIndex);
        byte[] plain = new byte[text.length() * 2];
        for (int i = 0; i < text.length(); i++) {
            char unit = text.charAt(i);
            plain[2 * i] = (byte) (unit >>> 8);
            plain[2 * i + 1] = (byte) unit;
        }
        byte[] cipher = crypt(key, nonce, plain);
        var bytes = new StringBuilder();
        for (int i = 0; i < cipher.length; i++) {
            if (i != 0) bytes.append(", ");
            bytes.append(cipher[i] & 0xff);
        }
        var words = new StringBuilder();
        for (int i = 0; i < 8; i++) words.append(Integer.toUnsignedString(word(key, i))).append(", ");
        for (int i = 0; i < 3; i++) words.append(Integer.toUnsignedString(word(nonce, i))).append(", ");
        words.setLength(words.length() - 2);
        String declaration = "static const unsigned char masked[] = {" + bytes + "};"
            + " static const uint32_t masked_key[] = {" + words + "};";
        String call = "masked_string(env, masked, " + plain.length + ", masked_key)";
        return new Encoded(declaration, call);
    }

    private static byte[] digest(String domain, long seed, int methodKey, int instructionIndex) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain.getBytes(StandardCharsets.US_ASCII));
            digest.update(ByteBuffer.allocate(16).putLong(seed).putInt(methodKey).putInt(instructionIndex).array());
            return digest.digest();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static byte[] crypt(byte[] key, byte[] nonce, byte[] plain) {
        int[] working = new int[16];
        // RFC 8439 numbers the first keystream block as counter 1.
        working[12] = 1;
        working[0] = 0x61707865;
        working[1] = 0x3320646e;
        working[2] = 0x79622d32;
        working[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) working[4 + i] = word(key, i);
        for (int i = 0; i < 3; i++) working[13 + i] = word(nonce, i);
        byte[] out = new byte[plain.length];
        int offset = 0;
        while (offset < out.length) {
            int[] block = block(working);
            working[12]++;
            for (int word = 0; word < 16 && offset < out.length; word++) {
                int value = block[word];
                for (int shift = 0; shift < 32 && offset < out.length; shift += 8)
                    out[offset] = (byte) (plain[offset++] ^ (value >>> shift));
            }
        }
        return out;
    }

    private static int[] block(int[] state) {
        int[] block = state.clone();
        for (int round = 0; round < 10; round++) {
            quarter(block, 0, 4, 8, 12);
            quarter(block, 1, 5, 9, 13);
            quarter(block, 2, 6, 10, 14);
            quarter(block, 3, 7, 11, 15);
            quarter(block, 0, 5, 10, 15);
            quarter(block, 1, 6, 11, 12);
            quarter(block, 2, 7, 8, 13);
            quarter(block, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) block[i] += state[i];
        return block;
    }

    private static void quarter(int[] state, int a, int b, int c, int d) {
        state[a] += state[b];
        state[d] = Integer.rotateLeft(state[d] ^ state[a], 16);
        state[c] += state[d];
        state[b] = Integer.rotateLeft(state[b] ^ state[c], 12);
        state[a] += state[b];
        state[d] = Integer.rotateLeft(state[d] ^ state[a], 8);
        state[c] += state[d];
        state[b] = Integer.rotateLeft(state[b] ^ state[c], 7);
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

            static jobject masked_string(JNIEnv *env, const unsigned char *cipher, jsize bytes, const uint32_t *params) {
                if (bytes <= 0 || bytes > %d || (bytes & 1) != 0) return NULL;
                if ((*env)->PushLocalFrame(env, 3) < 0) return NULL;
                unsigned char plain[%d];
                uint32_t state[16] = {
                    UINT32_C(0x61707865), UINT32_C(0x3320646e), UINT32_C(0x79622d32), UINT32_C(0x6b206574),
                    params[0], params[1], params[2], params[3], params[4], params[5], params[6], params[7],
                    UINT32_C(1), params[8], params[9], params[10]
                };
                uint32_t block[16];
                jsize produced = 0;
                while (produced < bytes) {
                    chacha_block(state, block);
                    state[12]++;
                    for (int word = 0; word < 16 && produced < bytes; word++) {
                        uint32_t value = block[word];
                        for (int shift = 0; shift < 32 && produced < bytes; shift += 8) {
                            plain[produced] = (unsigned char)(cipher[produced] ^ ((value >> shift) & 0xff));
                            produced++;
                        }
                    }
                }
                jchar units[%d];
                jsize length = bytes / 2;
                for (jsize i = 0; i < length; i++)
                    units[i] = (jchar)(((uint32_t)plain[2 * i] << 8) | plain[2 * i + 1]);
                jstring string = (*env)->NewString(env, units, length);
                jobject interned = NULL;
                if (string != NULL && !(*env)->ExceptionCheck(env)) {
                    jclass type = (*env)->GetObjectClass(env, string);
                    if (type != NULL && !(*env)->ExceptionCheck(env)) {
                        jmethodID method = (*env)->GetMethodID(env, type, "intern", "()Ljava/lang/String;");
                        if (method != NULL && !(*env)->ExceptionCheck(env))
                            interned = (*env)->CallObjectMethodA(env, string, method, NULL);
                    }
                }
                if ((*env)->ExceptionCheck(env)) interned = NULL;
                return (*env)->PopLocalFrame(env, interned);
            }

            """.formatted(MAX_UNITS * 2, MAX_UNITS * 2, MAX_UNITS);
    }
}

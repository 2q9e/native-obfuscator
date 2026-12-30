package dev.nativeobfuscator.translate;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.StringJoiner;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encrypts native string literals and registration data before generating C. */
public final class NativeStrings {
    // A class-file CONSTANT_Utf8 payload is at most 65,535 bytes.
    private static final int MAX_UNITS = 65_535;

    public static final int SHARE_BYTES = 32;

    private NativeStrings() {}

    /**
     * Per-build archive basename for the string-share material (formerly the fixed literal
     * {@code string-material.bin}), derived from the loader's per-build simple class name so no fixed
     * resource name recurs across builds. MUST match {@code NativeRuntime#resourceName} byte for byte:
     * FNV-1a over {@code simpleName + "/" + label}, three xorshift64 rounds, zero-padded lower-case hex.
     */
    public static String shareResourceName(String loaderSimpleName) {
        return resourceName(loaderSimpleName, "share");
    }

    /**
     * Per-build archive directory for the registration resources (formerly the fixed segment
     * {@code registration/}), derived the same way as {@link #shareResourceName}. The per-index
     * {@code /N.bin} leaf is kept structural (consumers order by index). MUST match
     * {@code NativeRuntime#resourceName(loaderSimpleName, "registration")} byte for byte.
     */
    public static String registrationDirName(String loaderSimpleName) {
        return resourceName(loaderSimpleName, "registration");
    }

    private static String resourceName(String loaderSimpleName, String label) {
        String material = loaderSimpleName + "/" + label;
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < material.length(); i++) {
            h ^= material.charAt(i);
            h *= 0x100000001b3L;
        }
        h ^= h << 13; h ^= h >>> 7; h ^= h << 17;
        String hex = Long.toHexString(h);
        return "0000000000000000".substring(hex.length()) + hex;
    }

    /** Deterministic archive-side share. The native library contains the other share. */
    public static byte[] archiveShare(String runtimeId, long seed) {
        return material("archive-share/v1", runtimeId, "", 0, seed, new byte[0]).key();
    }

    record Encoded(String declaration, String call) {}
    record Material(byte[] key, byte[] nonce) {}
    public record Registration(byte[] bytes, String keyWords) {}

    enum Lookup {
        CLASS("jclass", "FindClass"),
        FIELD("jfieldID", "GetFieldID"), STATIC_FIELD("jfieldID", "GetStaticFieldID"),
        METHOD("jmethodID", "GetMethodID"), STATIC_METHOD("jmethodID", "GetStaticMethodID");

        private final String result;
        private final String jni;

        Lookup(String result, String jni) {
            this.result = result;
            this.jni = jni;
        }
    }

    /** Emits one helper per distinct JNI lookup in a method. */
    static final class Linkage {
        private record Site(Lookup lookup, String name, String descriptor) {}

        private final String method;
        private final String symbol;
        private final Long seed;
        private final byte[] share;
        private final Map<Site, String> helpers = new LinkedHashMap<>();
        private final StringBuilder declarations = new StringBuilder();

        Linkage(String method, String symbol, Long seed, byte[] share) {
            this.method = method;
            this.symbol = symbol;
            this.seed = seed;
            this.share = share;
        }

        String lookup(Lookup lookup, String name, String descriptor) {
            if (seed == null) return jniCall(lookup, cString(name), descriptor == null ? null : cString(descriptor));
            String helper = helpers.computeIfAbsent(new Site(lookup, name, descriptor), this::declare);
            return helper + (descriptor == null ? "(env)" : "(env, declaring)");
        }

        StringBuilder declarations() { return declarations; }
        int count() { return helpers.size(); }

        private String declare(Site site) {
            byte[] name = modifiedUtf8(site.name());
            byte[] descriptor = site.descriptor() == null ? new byte[0] : modifiedUtf8(site.descriptor());
            int descriptorOffset = name.length + 1;
            int length = site.descriptor() == null ? descriptorOffset : descriptorOffset + descriptor.length + 1;
            byte[] plain = Arrays.copyOf(name, length);
            System.arraycopy(descriptor, 0, plain, descriptorOffset, descriptor.length);
            int index = helpers.size();
            var material = material("native-linkage/v1", method, symbol, index, seed, plain);
            byte[] cipher = crypt(material.key(), material.nonce(), plain);
            String helper = symbol + "_link_" + index;
            Lookup lookup = site.lookup();
            String nameExpression = "(const char *)text";
            String descExpression = site.descriptor() == null ? null : "(const char *)text + " + descriptorOffset;
            declarations.append("static inline ").append(lookup.result).append(' ').append(helper)
                .append(site.descriptor() == null ? "(JNIEnv *env) {\n" : "(JNIEnv *env, jclass declaring) {\n")
                .append("    static const volatile unsigned char cipher[] = {").append(cBytes(cipher)).append("};\n")
                .append("    NDBG_SK static const volatile uint32_t words[] = {").append(keyWords(material, share)).append("};\n")
                .append("    unsigned char local[").append(Math.min(length, 256)).append("];\n")
                .append("    unsigned char *text = masked_linkage(env, cipher, sizeof cipher, words, local, sizeof local);\n")
                .append("    if (text == NULL) return NULL;\n")
                .append("    ").append(lookup.result).append(" result = ").append(jniCall(lookup, nameExpression, descExpression))
                .append(";\n    chacha_clear(text, sizeof cipher);\n    if (text != local) free(text);\n")
                .append("    return result;\n}\n\n");
            return helper;
        }

        private static String jniCall(Lookup lookup, String name, String descriptor) {
            return "(*env)->" + lookup.jni + "(env, " + (descriptor == null ? name : "declaring, " + name + ", " + descriptor)
                + ")";
        }
    }

    private static byte[] modifiedUtf8(String value) {
        var bytes = new ByteArrayOutputStream(value.length());
        for (int i = 0; i < value.length(); i++) {
            int unit = value.charAt(i);
            if (unit >= 1 && unit <= 127) {
                bytes.write(unit);
            } else if (unit <= 2047) {
                bytes.write(0xc0 | (unit >> 6));
                bytes.write(0x80 | (unit & 63));
            } else {
                bytes.write(0xe0 | (unit >> 12));
                bytes.write(0x80 | ((unit >> 6) & 63));
                bytes.write(0x80 | (unit & 63));
            }
        }
        return bytes.toByteArray();
    }

    private static String cString(String value) {
        // Fixed-width octal escapes cannot absorb adjacent digits.
        var encoded = new StringBuilder("\"");
        for (byte unit : modifiedUtf8(value)) {
            int bits = unit & 0xff;
            encoded.append('\\').append(bits >> 6).append((bits >> 3) & 7).append(bits & 7);
        }
        return encoded.append('"').toString();
    }

    static Encoded encode(String text, String method, String symbol, int instructionIndex, long seed, byte[] share) {
        if (text.length() > MAX_UNITS) throw new IllegalArgumentException("Invalid class-file string length");
        byte[] plain = utf16(text);
        var material = material(method, symbol, instructionIndex, seed, plain);
        byte[] cipher = crypt(material.key(), material.nonce(), plain);
        String declaration = "static const volatile unsigned char masked[] = {" + cBytes(cipher) + "};"
            + " NDBG_SK static const volatile uint32_t masked_words[] = {" + keyWords(material, share) + "};";
        String call = "masked_string(env, masked, " + plain.length + ", masked_words, &string_intern)";
        return new Encoded(declaration, call);
    }

    private static String cBytes(byte[] cipher) {
        var bytes = new StringBuilder();
        for (int i = 0; i < cipher.length; i++) {
            if (i != 0) bytes.append(i % 16 == 0 ? ",\n        " : ", ");
            bytes.append(cipher[i] & 0xff);
        }
        return cipher.length == 0 ? "0" : bytes.toString();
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

    // The post-link seal locates this section and XORs the integrity hash into the key material it
    // holds: a read-only __TEXT section on macOS (the loader never rewrites it), a named section on
    // Linux and Windows, and nothing elsewhere. aligned(4) gives the reliable word stride the seal
    // walks. Shared so the VM program key can be bound even when string masking is off.
    static String ndbgSectionMacro(String sk) {
        return "#if defined(__APPLE__) && defined(__MACH__)\n"
            + "#define NDBG_SK __attribute__((aligned(4), section(\"__TEXT," + sk + "\"), used))\n"
            + "#elif defined(__linux__) || defined(_WIN32)\n"
            + "#define NDBG_SK __attribute__((aligned(4), section(\"" + sk + "\"), used))\n"
            + "#else\n#define NDBG_SK\n#endif\n";
    }

    // Places a function in the same ndbgcode section the post-link seal hashes and the runtime
    // NAME_integrity/key-fold recompute, so patching that function changes the baked hash and the
    // folded key no longer cancels -- the VM program (and masked strings) then decrypt to garbage
    // instead of the attacker recovering the plaintext stream from a patched decryptor. noinline
    // keeps the executed bytes in the sealed out-of-line copy rather than an inlined, unsealed copy
    // in a caller. Defined only when the key is bound (keyfold active); otherwise it is a no-op and
    // the decryptor is an ordinary function, so a non-bound build is byte-for-byte unchanged. The
    // #ifndef guard makes it safe to emit from both the string and the VM-program support paths.
    static String ndbgCodeMacro(String code) {
        return "#ifndef NDBG_CODE\n"
            + "#if defined(__APPLE__) && defined(__MACH__)\n"
            + "#define NDBG_CODE __attribute__((noinline, section(\"__TEXT," + code + "\"), used))\n"
            + "#elif defined(__linux__) || defined(_WIN32)\n"
            + "#define NDBG_CODE __attribute__((noinline, section(\"" + code + "\"), used))\n"
            + "#else\n#define NDBG_CODE\n#endif\n"
            + "#endif\n";
    }

    static String chachaSupport() {
        // chacha_rotate/chacha_quarter are forced inline so the entire round function folds into the
        // sealed chacha_block below; otherwise an out-of-line copy of them in an unsealed section could
        // be patched to alter the keystream without changing chacha_block's hash. chacha_block itself
        // carries NDBG_CODE, binding the core keystream generator (used by both the masked-string and
        // the VM-program decryptors) into the anti-tamper seal.
        return """
            static inline __attribute__((always_inline)) uint32_t chacha_rotate(uint32_t value, int count) {
                return (value << count) | (value >> (32 - count));
            }

            static inline __attribute__((always_inline)) void chacha_quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
                *a += *b; *d ^= *a; *d = chacha_rotate(*d, 16);
                *c += *d; *b ^= *c; *b = chacha_rotate(*b, 12);
                *a += *b; *d ^= *a; *d = chacha_rotate(*d, 8);
                *c += *d; *b ^= *c; *b = chacha_rotate(*b, 7);
            }

            NDBG_CODE static void chacha_block(const uint32_t input[16], uint32_t output[16]) {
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

            """;
    }

    static String support(String keyfoldFn, AntiDebug.SectionNames sec) {
        // When anti-debug is active its code hash is folded into the ChaCha key here, so a static
        // patch of the detector code yields garbage plaintext instead of a bypassable branch. The
        // key-material arrays go in a section the post-link seal locates and XORs the hash into: a
        // read-only __TEXT section on macOS (the loader never rewrites it), a named section on Linux
        // and Windows. The macro compiles to nothing when anti-debug is absent, so strings are then
        // unchanged. aligned(4) gives a reliable 44-byte stride (8 key + 3 nonce words) the seal walks.
        String sectionMacro = keyfoldFn == null ? "#define NDBG_SK\n" : ndbgSectionMacro(sec.sk());
        // NDBG_CODE seals the ChaCha keystream core (see chachaSupport); a no-op when the key is unbound.
        sectionMacro += keyfoldFn == null ? "#ifndef NDBG_CODE\n#define NDBG_CODE\n#endif\n" : ndbgCodeMacro(sec.code());
        String foldDeclaration = keyfoldFn == null ? "" : "static uint32_t " + keyfoldFn + "(unsigned);\n";
        String foldTerm = keyfoldFn == null ? "" : " ^ " + keyfoldFn + "(i)";
        return sectionMacro + foldDeclaration + chachaSupport() + ("""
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
                for (int i = 0; i < 8; i++) state[4 + i] = params[i] ^ chacha_archive_share[i]FOLDTERM;
                state[12] = UINT32_C(1);
                for (int i = 0; i < 3; i++) state[13 + i] = params[8 + i];
            }

            static inline unsigned char *masked_linkage(JNIEnv *env, const volatile unsigned char *cipher, size_t length,
                                                  const volatile uint32_t *params, unsigned char *local, size_t capacity) {
                unsigned char *text = length <= capacity ? local : malloc(length);
                if (text == NULL) {
                    jclass error = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
                    if (error != NULL) {
                        (*env)->ThrowNew(env, error, "Native linkage buffer");
                        (*env)->DeleteLocalRef(env, error);
                    }
                    return NULL;
                }
                uint32_t state[16], block[16];
                chacha_init(state, params);
                for (size_t offset = 0; offset < length;) {
                    chacha_block(state, block);
                    state[12]++;
                    for (unsigned i = 0; i < 64 && offset < length; i++, offset++) {
                        uint32_t key = block[i / 4] >> (8 * (i %% 4));
                        text[offset] = cipher[offset] ^ (unsigned char)key;
                    }
                }
                chacha_clear(block, sizeof block);
                chacha_clear(state, sizeof state);
                return text;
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

            """).formatted(MAX_UNITS * 2).replace("FOLDTERM", foldTerm);
    }
}

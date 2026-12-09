package dev.nativeobfuscator.translate;

import java.util.SplittableRandom;

/** Masks short UTF-16 string loads before the generated C is compiled. */
final class NativeStrings {
    private static final int MAX_UNITS = 512;

    private NativeStrings() {}

    static boolean eligible(String value) {
        return !value.isEmpty() && value.length() <= MAX_UNITS;
    }

    record Encoded(String declaration, String call) {}

    static Encoded encode(String text, int instructionIndex, int methodKey, long seed) {
        int initial = new SplittableRandom(seed ^ ((long) methodKey << 32) ^ instructionIndex).nextInt() | 1;
        int state = initial;
        var encoded = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            state ^= state << 13;
            state ^= state >>> 17;
            state ^= state << 5;
            if (i != 0) encoded.append(", ");
            encoded.append((state ^ text.charAt(i)) & 0xffff);
        }
        String declaration = "static const volatile uint16_t masked[] = {" + encoded + "};";
        String call = "masked_string(env, masked, " + text.length() + ", UINT32_C("
            + Integer.toUnsignedString(initial) + "))";
        return new Encoded(declaration, call);
    }

    static String support() {
        return """
            static jobject masked_string(JNIEnv *env, const volatile uint16_t *encoded, jsize length, uint32_t state) {
                if ((*env)->PushLocalFrame(env, 3) < 0) return NULL;
                jchar units[%d];
                for (jsize i = 0; i < length; i++) {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    units[i] = (jchar)(encoded[i] ^ state);
                }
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

            """.formatted(MAX_UNITS);
    }
}

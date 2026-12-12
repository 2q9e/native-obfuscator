package dev.nativeobfuscator.translate;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Applies one ChaCha20 block to each eight-instruction chunk of a VM program. */
public final class VmProgramCipher {
    private final int[] parameters = new int[11];
    private final int[] stream;

    VmProgramCipher(long seed, String symbol, int instructions) {
        stream = new int[Math.multiplyExact(instructions, 2)];
        try {
            var derivation = MessageDigest.getInstance("SHA-512");
            derivation.update("Native Obfuscator VM program v1\0".getBytes(StandardCharsets.US_ASCII));
            derivation.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
            byte[] material = derivation.digest(symbol.getBytes(StandardCharsets.UTF_8));
            ByteBuffer.wrap(material).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(parameters);
            var key = new SecretKeySpec(Arrays.copyOf(material, 32), "ChaCha20");
            var nonce = new ChaCha20ParameterSpec(Arrays.copyOfRange(material, 32, 44), 1);
            Cipher cipher = Cipher.getInstance("ChaCha20");
            cipher.init(Cipher.ENCRYPT_MODE, key, nonce);
            byte[] bytes = cipher.doFinal(new byte[Math.multiplyExact(stream.length, Integer.BYTES)]);
            ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(stream);
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Cannot encrypt VM instruction chunks", failure);
        }
    }

    int word(int pc, int column, int value) {
        return value ^ stream[2 * pc + column];
    }

    void appendParameters(StringBuilder code) {
        code.append("    static const volatile uint32_t vm_cipher[11] = {");
        for (int parameter : parameters)
            code.append(" UINT32_C(").append(Integer.toUnsignedString(parameter)).append("),");
        code.append(" };\n");
    }

    static void appendLocals(StringBuilder code) {
        code.append("    uint32_t vm_stream[16];\n    unsigned vm_cached_chunk = UINT32_MAX;\n");
    }

    static void appendChunk(StringBuilder code) {
        code.append("""
                    unsigned vm_chunk = pc >> 3;
                    if (vm_cached_chunk != vm_chunk) {
                        vm_program_chunk(vm_cipher, vm_chunk + 1U, vm_stream);
                        vm_cached_chunk = vm_chunk;
                    }
                    const uint32_t *vm_words = vm_stream + 2U * (pc & 7U);
            """);
    }

    public static String support(boolean stringSupport) {
        return (stringSupport ? "" : NativeStrings.chachaSupport()) + """
            static void vm_program_chunk(const volatile uint32_t params[11], uint32_t counter,
                                         uint32_t output[16]) {
                uint32_t state[16] = { UINT32_C(0x61707865), UINT32_C(0x3320646e),
                                       UINT32_C(0x79622d32), UINT32_C(0x6b206574) };
                for (unsigned i = 0; i < 8; i++) state[4 + i] = params[i];
                state[12] = counter;
                for (unsigned i = 0; i < 3; i++) state[13 + i] = params[8 + i];
                chacha_block(state, output);
            }

            """;
    }
}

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
        // NDBG_SK places the key material in the section the post-link seal folds the anti-debug code
        // hash into (matching the string key arrays, same 11-word layout); it is a no-op macro when
        // anti-debug is absent, so the key is then an ordinary constant.
        code.append("    NDBG_SK static const volatile uint32_t vm_cipher[11] = {");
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

    /**
     * VM program decryption support. When {@code keyfold} is non-null (anti-debug and string masking
     * both active) the eight key words are XORed with the shared anti-debug fold accessor: the post-link
     * seal folds the integrity hash into the same {@code vm_cipher} arrays (they sit in {@code ndbgsk}),
     * so an intact build cancels back to the real key while a patched or dumped binary decrypts the VM
     * program to garbage. The {@code NDBG_SK} guard keeps the key a plain constant when the macro is
     * otherwise undefined (no string masking), so a non-bound build is unchanged.
     */
    public static String support(boolean stringSupport, String keyfold, AntiDebug.SectionNames sec) {
        String fold = keyfold == null ? "" : " ^ " + keyfold + "(i)";
        String foldDeclaration = keyfold == null ? "" : "static uint32_t " + keyfold + "(unsigned);\n";
        // When string masking also runs, its support defines NDBG_SK first and this #ifndef skips.
        // When it does not but the key is bound (anti-debug + lazy decrypt), define the real sealed
        // section here so vm_cipher lands in it; otherwise NDBG_SK compiles to nothing.
        String sectionGuard = keyfold == null
            ? "#ifndef NDBG_SK\n#define NDBG_SK\n#endif\n"
            : "#ifndef NDBG_SK\n" + NativeStrings.ndbgSectionMacro(sec.sk()) + "#endif\n";
        // Seal the VM-program decryptor (vm_program_chunk) and, when the string path did not already
        // emit it, the ChaCha core, into the anti-tamper section. When the key is unbound NDBG_CODE is
        // a no-op, so an unbound build is unchanged. Guarded, so it is safe if the string support path
        // already defined NDBG_CODE earlier in the same unit.
        sectionGuard += keyfold == null ? "#ifndef NDBG_CODE\n#define NDBG_CODE\n#endif\n" : NativeStrings.ndbgCodeMacro(sec.code());
        return sectionGuard + foldDeclaration + (stringSupport ? "" : NativeStrings.chachaSupport()) + ("""
            NDBG_CODE static void vm_program_chunk(const volatile uint32_t params[11], uint32_t counter,
                                         uint32_t output[16]) {
                uint32_t state[16] = { UINT32_C(0x61707865), UINT32_C(0x3320646e),
                                       UINT32_C(0x79622d32), UINT32_C(0x6b206574) };
                for (unsigned i = 0; i < 8; i++) state[4 + i] = params[i]%s;
                state[12] = counter;
                for (unsigned i = 0; i < 3; i++) state[13 + i] = params[8 + i];
                chacha_block(state, output);
            }

            """).formatted(fold);
    }
}

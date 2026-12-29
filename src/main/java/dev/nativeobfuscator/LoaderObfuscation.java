package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Hardens the generated runtime loader so its bytecode does not hand an analyst the protection scheme
 * in clear text.
 *
 * <p>The loader ({@code NativeRuntime}, renamed {@code Runtime<hex>} per build) is a plain Java class:
 * a decompiler reads every resource name it fetches ({@code layout.bin}, {@code string-material.bin},
 * {@code registration/}, {@code .sha256}), the payload key label, the {@code /dev/shm} path and the
 * {@code nativeobfuscator.*} system-property names straight off its string constants — a complete map
 * of how to find, decrypt and tamper with the payload. This pass rewrites each such constant into
 * hex-encoded ciphertext and a call to the loader's own {@code decode} method, so those strings are no
 * longer present in clear and a grep or a static scheme-matcher across releases finds nothing.
 *
 * <p>The keystream is an {@code xorshift64} seeded by FNV-1a over the loader's own (per-build) binary
 * class name — the identical derivation {@code NativeRuntime#stringKey} performs at run time — so the
 * ciphertext differs every build, there is no separate key constant to lift, and decoding needs
 * nothing but the class itself. It is deliberately not cryptographic: a loader must be able to decrypt
 * itself, so the ceiling is defeating static reading, greps and cross-release signature matching, not a
 * running attacker. The transform is stack-neutral (a {@code String} constant becomes a {@code String}
 * returned by {@code decode}), so it needs no frame recomputation, and the build folds the hash of the
 * resulting bytes into the payload key, keeping the loader-binding check intact.
 */
final class LoaderObfuscation {
    private static final int MIN_LENGTH = 3;

    private LoaderObfuscation() {}

    /** Returns {@code classBytes} with the loader's string constants rewritten, keyed by its own name. */
    static byte[] encryptStrings(byte[] classBytes, String loaderInternalName) {
        var node = new ClassNode();
        new ClassReader(classBytes).accept(node, 0);
        long key = fnv1a(loaderInternalName.replace('/', '.'));
        for (MethodNode method : node.methods) {
            // decode/stringKey must keep their own literals and must not call themselves recursively.
            if (method.name.equals("decode") || method.name.equals("stringKey") || method.instructions == null)
                continue;
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String text && text.length() >= MIN_LENGTH) {
                    ldc.cst = encode(text, key);
                    method.instructions.insert(insn, new MethodInsnNode(Opcodes.INVOKESTATIC, node.name,
                        "decode", "(Ljava/lang/String;)Ljava/lang/String;", false));
                    insn = insn.getNext();   // step over the call just inserted
                }
            }
        }
        var writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static long fnv1a(String value) {
        long hash = 0xcbf29ce484222325L;
        for (int i = 0; i < value.length(); i++) {
            hash ^= value.charAt(i);
            hash *= 0x100000001b3L;
        }
        return hash;
    }

    // Mirrors NativeRuntime#decode byte for byte: xorshift64 from the name-derived key, one step per
    // UTF-8 byte, XOR, lower-case hex. decode restarts the keystream from the key for every string, so
    // encoding does too.
    private static String encode(String value, long key) {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        long state = key;
        var hex = new StringBuilder(data.length * 2);
        for (byte datum : data) {
            state ^= state << 13;
            state ^= state >>> 7;
            state ^= state << 17;
            int masked = (datum ^ (int) state) & 0xFF;
            hex.append(Character.forDigit(masked >>> 4, 16)).append(Character.forDigit(masked & 0xF, 16));
        }
        return hex.toString();
    }
}

package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Hardens the generated runtime loader so its bytecode does not hand an analyst the protection scheme
 * in clear text.
 *
 * <p>The loader ({@code NativeRuntime}, renamed {@code Runtime<hex>} per build) is a plain Java class:
 * a decompiler reads every resource name it fetches (the {@code registration/} and {@code .sha256}
 * names; the payload-seed and string-share resource names are now per-build tokens derived from the
 * loader's own class name, see {@code NativeRuntime#resourceName}), the payload key label, the
 * {@code /dev/shm} path and the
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

    /**
     * Returns {@code classBytes} with the loader's string constants rewritten, keyed by its own name and,
     * when {@code passphrase} is non-null, by an out-of-artifact secret the runtime reads from the
     * environment ({@code --native-key-password}). The passphrase itself is never stored; only its effect
     * on the keystream is. A null or empty passphrase leaves the keystream byte-for-byte identical to the
     * name-only derivation, so builds without one are unchanged.
     */
    static byte[] encryptStrings(byte[] classBytes, String loaderInternalName, String passphrase) {
        var node = new ClassNode();
        new ClassReader(classBytes).accept(node, 0);
        long key = fnv1a(loaderInternalName.replace('/', '.')) ^ fold(passphrase);
        for (MethodNode method : node.methods) {
            // P3: when the build bound no out-of-artifact secret, the loader must not consult the process-wide
            // NATIVE_OBFUSCATOR_KEY env var or nativeobfuscator.key property at all. Another component in the
            // same JVM could set them and silently shift this component's key, breaking a build that requested
            // none. Pin the lookup to "no passphrase" by rewriting passphraseMaterial to return null; this keeps
            // the string keystream and payload key byte-for-byte identical to the name-only derivation the build
            // used. A build that did bind a passphrase leaves the environment lookup intact.
            if (method.name.equals("passphraseMaterial") && method.instructions != null) {
                if (passphrase == null || passphrase.isEmpty()) {
                    method.instructions.clear();
                    method.tryCatchBlocks.clear();
                    method.localVariables = null;
                    method.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
                    method.instructions.add(new InsnNode(Opcodes.ARETURN));
                }
                continue;
            }
            // decode/stringKey must keep their own literals and must not call themselves recursively.
            // passphraseFold sits on stringKey's call path, so if its literals were wrapped in decode() the
            // result would be decode -> stringKey -> passphraseFold -> ... -> decode, an infinite recursion.
            // Its literals (the env-var name, "SHA-256") are not secret, so they stay in clear like decode.
            if (method.name.equals("decode") || method.name.equals("stringKey")
                    || method.name.equals("passphraseFold")
                    || method.instructions == null)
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

    // Folds a passphrase into the string keystream seed. Must match NativeRuntime#passphraseFold byte for
    // byte: SHA-256 of the UTF-8 phrase, then XOR the 32 digest bytes into one 64-bit word. A null or
    // empty passphrase contributes zero, leaving the name-only keystream unchanged.
    static long fold(String passphrase) {
        if (passphrase == null || passphrase.isEmpty()) return 0L;
        byte[] material;
        try {
            material = MessageDigest.getInstance("SHA-256").digest(passphrase.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 unavailable for key passphrase", unavailable);
        }
        long value = 0L;
        for (int i = 0; i < material.length; i++) value ^= (long) (material[i] & 0xff) << (8 * (i % 8));
        return value;
    }

    // SHA-256 of the UTF-8 passphrase, or null when none; mixed into the payload key the same way the
    // runtime loader does. Kept here so the build has one passphrase-to-material routine.
    static byte[] passphraseMaterial(String passphrase) {
        if (passphrase == null || passphrase.isEmpty()) return null;
        try {
            return MessageDigest.getInstance("SHA-256").digest(passphrase.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 unavailable for key passphrase", unavailable);
        }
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

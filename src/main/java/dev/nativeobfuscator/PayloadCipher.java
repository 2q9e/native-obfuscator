package dev.nativeobfuscator;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Encrypts the compiled native library at rest so the staged archive carries an opaque blob rather
 * than a recognisable PE/ELF/Mach-O image. Each target derives its own key from the payload seed and
 * the target key, so the same seed never reuses a keystream across targets.
 *
 * <p>The keystream is SHA-256 run in counter mode (block i is {@code SHA-256(key || counter_i)}), and
 * the payload is simply XORed with it, so encryption and decryption are the same operation. This is
 * chosen over the JDK {@code ChaCha20} cipher because the decrypting half lives in the runtime loader
 * ({@code NativeRuntime}), which is compiled to a Java 8 baseline where that cipher does not exist;
 * the loader reimplements the identical construction with {@link MessageDigest} only, so no bespoke
 * block cipher and no JCE call ship in the loader. The key is necessarily present (the program must
 * load itself), exactly as with any self-decrypting packer; the goal is to defeat static triage of
 * the payload, not to withhold the key from a determined dynamic analyst.
 */
final class PayloadCipher {
    /** Domain-separation label; must match the copy in {@code NativeRuntime}. */
    static final String LABEL = "Native Obfuscator payload v1\0";
    private static final int BLOCK = 32;

    private PayloadCipher() {}

    /** Derives the 32-byte keystream key for a target. Must match {@code NativeRuntime}. */
    static byte[] key(long seed, String targetKey) {
        try {
            MessageDigest derivation = MessageDigest.getInstance("SHA-512");
            derivation.update(LABEL.getBytes(StandardCharsets.US_ASCII));
            derivation.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
            byte[] digest = derivation.digest(targetKey.getBytes(StandardCharsets.UTF_8));
            return Arrays.copyOf(digest, BLOCK);
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-512 unavailable for payload key derivation", failure);
        }
    }

    /** XORs {@code data} with the SHA-256 counter-mode keystream; its own inverse. */
    static byte[] apply(byte[] key, byte[] data) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] output = new byte[data.length];
            byte[] counter = new byte[Long.BYTES];
            long block = 0;
            for (int offset = 0; offset < data.length; offset += BLOCK, block++) {
                for (int i = 0; i < Long.BYTES; i++) counter[i] = (byte) (block >>> (8 * i));
                sha.update(key);
                sha.update(counter);
                byte[] keystream = sha.digest();
                int span = Math.min(BLOCK, data.length - offset);
                for (int i = 0; i < span; i++) output[offset + i] = (byte) (data[offset + i] ^ keystream[i]);
            }
            return output;
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 unavailable for payload encryption", failure);
        }
    }

    /** Encrypts {@code plaintext} for a target. */
    static byte[] encrypt(long seed, String targetKey, byte[] plaintext) {
        byte[] key = key(seed, targetKey);
        try {
            return apply(key, plaintext);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** The eight big-endian seed bytes embedded for the loader to re-derive the key. */
    static byte[] seedResource(long seed) {
        return ByteBuffer.allocate(Long.BYTES).putLong(seed).array();
    }
}

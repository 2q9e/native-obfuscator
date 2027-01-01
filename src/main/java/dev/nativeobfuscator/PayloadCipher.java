package dev.nativeobfuscator;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Encrypts the compiled native library at rest so the staged archive carries an opaque blob rather
 * than a recognisable PE/ELF/Mach-O image.
 *
 * <p>The decryption key for each target is {@code SHA-512(label | seed | loaderHash | targetKey)}:
 * <ul>
 *   <li>the per-build {@code seed} varies output between builds;
 *   <li>{@code loaderHash} is the SHA-256 of the runtime loader's own class bytes, so patching the
 *       loader (for example to dump the decrypted image or skip the checksum) changes the hash, the
 *       key derives wrong, and the payload decrypts to garbage — the same detect-and-corrupt stance
 *       the VM-program cipher takes, but reached in pure Java before any native code runs;
 *   <li>{@code targetKey} keeps per-target keystreams distinct so one seed never reuses a keystream.
 * </ul>
 *
 * <p>The keystream is SHA-256 in counter mode (block i is {@code SHA-256(key | counter_i)}) and the
 * payload is XORed with it, so encryption and decryption are one operation. This is chosen over the
 * JDK {@code ChaCha20} cipher because the decrypting half lives in the runtime loader
 * ({@code NativeRuntime}), compiled to a Java 8 baseline where that cipher does not exist; the loader
 * reimplements the identical construction with {@link MessageDigest} only. The embedded seed is
 * stored XORed with the loader hash rather than in the clear, so the archive carries no plainly
 * recoverable key resource; as with any self-decrypting packer the material to decrypt is ultimately
 * present, so the goal is to bind decryption to an untampered loader and defeat static triage, not to
 * withhold the key from a determined dynamic analyst.
 */
final class PayloadCipher {
    /** Domain-separation label; must match the copy in {@code NativeRuntime}. */
    static final String LABEL = "Native Obfuscator payload v2\0";
    private static final int BLOCK = 32;

    private PayloadCipher() {}

    /**
     * Per-build archive basename for the loader-masked seed (formerly the fixed literal
     * {@code layout.bin}), derived from the loader's per-build simple class name so no fixed resource
     * name recurs across builds. MUST match {@code NativeRuntime#resourceName} byte for byte: FNV-1a
     * over {@code simpleName + "/" + label}, three xorshift64 rounds, zero-padded lower-case hex.
     */
    static String seedResourceName(String loaderSimpleName) {
        String material = loaderSimpleName + "/" + "layout";
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < material.length(); i++) {
            h ^= material.charAt(i);
            h *= 0x100000001b3L;
        }
        h ^= h << 13; h ^= h >>> 7; h ^= h << 17;
        String hex = Long.toHexString(h);
        return "0000000000000000".substring(hex.length()) + hex;
    }

    /**
     * Derives the 32-byte keystream key for a target. Must match {@code NativeRuntime}. When
     * {@code passphrase} is non-null (the SHA-256 of the {@code --native-key-password} secret) it is
     * mixed in after the loader hash, exactly as the runtime loader does from the environment, so the
     * key depends on a secret that does not ship in the artifact. A null passphrase leaves the digest
     * identical to the self-contained derivation.
     */
    static byte[] key(long seed, byte[] loaderHash, String targetKey, byte[] passphrase) {
        try {
            MessageDigest derivation = MessageDigest.getInstance("SHA-512");
            derivation.update(LABEL.getBytes(StandardCharsets.US_ASCII));
            derivation.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
            derivation.update(loaderHash);
            if (passphrase != null) derivation.update(passphrase);
            byte[] digest = derivation.digest(targetKey.getBytes(StandardCharsets.UTF_8));
            try {
                return Arrays.copyOf(digest, BLOCK);
            } finally {
                Arrays.fill(digest, (byte) 0);
            }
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
                try {
                    int span = Math.min(BLOCK, data.length - offset);
                    for (int i = 0; i < span; i++) output[offset + i] = (byte) (data[offset + i] ^ keystream[i]);
                } finally {
                    Arrays.fill(keystream, (byte) 0);
                }
            }
            return output;
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 unavailable for payload encryption", failure);
        }
    }

    /** Encrypts {@code plaintext} for a target, binding the key to the loader hash and optional passphrase. */
    static byte[] encrypt(long seed, byte[] loaderHash, String targetKey, byte[] passphrase, byte[] plaintext) {
        byte[] key = key(seed, loaderHash, targetKey, passphrase);
        try {
            return apply(key, plaintext);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** The eight seed bytes, masked with the first eight loader-hash bytes, for the loader to recover. */
    static byte[] seedResource(long seed, byte[] loaderHash) {
        byte[] masked = ByteBuffer.allocate(Long.BYTES).putLong(seed).array();
        for (int i = 0; i < masked.length; i++) masked[i] ^= loaderHash[i];
        return masked;
    }
}

package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;

/**
 * Pins the at-rest payload cipher contract that the Java 8 runtime loader
 * ({@code dev.nativeobfuscator.runtime.NativeRuntime}) must reverse byte for byte: the key is bound
 * to the loader-class hash, so a patched loader derives a different key, and the reference keystream
 * below is recomputed from first principles so a change on either side is caught here.
 */
public final class PayloadCipherTest {
    public static void main(String[] args) throws Exception {
        byte[] loaderHash = sha256("loader class bytes".getBytes(StandardCharsets.UTF_8));
        byte[] patched = sha256("tampered loader bytes".getBytes(StandardCharsets.UTF_8));

        byte[] key = PayloadCipher.key(777L, loaderHash, "x86_64-windows", null);
        check(key.length == 32);
        check(Arrays.equals(key, PayloadCipher.key(777L, loaderHash, "x86_64-windows", null)));   // deterministic
        check(!Arrays.equals(key, PayloadCipher.key(777L, loaderHash, "aarch64-linux", null)));   // per-target
        check(!Arrays.equals(key, PayloadCipher.key(778L, loaderHash, "x86_64-windows", null)));  // per-seed
        check(!Arrays.equals(key, PayloadCipher.key(777L, patched, "x86_64-windows", null)));     // bound to the loader

        // An out-of-artifact passphrase (--native-key-password) folds into the key: present, it changes
        // the key; a different phrase changes it again; null leaves the self-contained key unchanged.
        byte[] secret = sha256("correct horse battery staple".getBytes(StandardCharsets.UTF_8));
        byte[] other = sha256("another phrase".getBytes(StandardCharsets.UTF_8));
        byte[] keyed = PayloadCipher.key(777L, loaderHash, "x86_64-windows", secret);
        check(!Arrays.equals(key, keyed));                                                  // passphrase changes the key
        check(Arrays.equals(keyed, PayloadCipher.key(777L, loaderHash, "x86_64-windows", secret))); // deterministic
        check(!Arrays.equals(keyed, PayloadCipher.key(777L, loaderHash, "x86_64-windows", other)));  // per-phrase

        for (int length : new int[] {0, 1, 31, 32, 33, 64, 200, 70000}) {
            byte[] plaintext = new byte[length];
            new Random(0x9E3779B9L * (length + 1)).nextBytes(plaintext);
            byte[] cipher = PayloadCipher.encrypt(777L, loaderHash, "x86_64-windows", null, plaintext);
            check(cipher.length == length);
            if (length > 0) check(!Arrays.equals(cipher, plaintext));                       // actually encrypted
            check(Arrays.equals(cipher, reference(777L, loaderHash, "x86_64-windows", null, plaintext)));
            byte[] recovered = PayloadCipher.apply(PayloadCipher.key(777L, loaderHash, "x86_64-windows", null), cipher);
            check(Arrays.equals(recovered, plaintext));                                     // self-inverse
            // With a passphrase the ciphertext differs and only the matching key recovers it.
            byte[] keyedCipher = PayloadCipher.encrypt(777L, loaderHash, "x86_64-windows", secret, plaintext);
            check(Arrays.equals(keyedCipher, reference(777L, loaderHash, "x86_64-windows", secret, plaintext)));
            if (length > 0) check(!Arrays.equals(keyedCipher, cipher));
            byte[] keyedRecovered = PayloadCipher.apply(
                PayloadCipher.key(777L, loaderHash, "x86_64-windows", secret), keyedCipher);
            check(Arrays.equals(keyedRecovered, plaintext));
        }

        // The stored resource is the eight seed bytes masked with the first loader-hash bytes.
        byte[] masked = PayloadCipher.seedResource(0x0102030405060708L, loaderHash);
        check(masked.length == 8);
        byte[] seedBytes = new byte[8];
        for (int i = 0; i < 8; i++) seedBytes[i] = (byte) (masked[i] ^ loaderHash[i]);
        check(Arrays.equals(seedBytes, new byte[] {1, 2, 3, 4, 5, 6, 7, 8}));

        System.out.println("PayloadCipherTest OK");
    }

    /** Independent reimplementation of the exact keystream the loader reverses. */
    private static byte[] reference(long seed, byte[] loaderHash, String target, byte[] passphrase, byte[] data) throws Exception {
        MessageDigest kdf = MessageDigest.getInstance("SHA-512");
        kdf.update("Native Obfuscator payload v2\0".getBytes(StandardCharsets.US_ASCII));
        byte[] seedBytes = new byte[8];
        for (int i = 0; i < 8; i++) seedBytes[i] = (byte) (seed >>> (8 * (7 - i)));  // big-endian
        kdf.update(seedBytes);
        kdf.update(loaderHash);
        if (passphrase != null) kdf.update(passphrase);
        byte[] key = Arrays.copyOf(kdf.digest(target.getBytes(StandardCharsets.UTF_8)), 32);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] output = new byte[data.length];
        byte[] counter = new byte[8];
        long block = 0;
        for (int offset = 0; offset < data.length; offset += 32, block++) {
            for (int i = 0; i < 8; i++) counter[i] = (byte) (block >>> (8 * i));      // little-endian
            sha.update(key);
            sha.update(counter);
            byte[] keystream = sha.digest();
            int span = Math.min(32, data.length - offset);
            for (int i = 0; i < span; i++) output[offset + i] = (byte) (data[offset + i] ^ keystream[i]);
        }
        return output;
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static void check(boolean result) {
        if (!result) throw new AssertionError("Unexpected payload cipher behaviour");
    }
}

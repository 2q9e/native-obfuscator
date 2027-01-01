package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Source of the small, unencrypted per-target native bootstrap stub.
 *
 * <p>The payload library is encrypted, so it cannot decrypt itself: something unencrypted has to
 * derive the key and decrypt it first. Historically that logic lived in the Java runtime loader,
 * where a decompiler reads it straight off the bytecode and a short script can replay the maths and
 * recover the key. This stub moves the key derivation (SHA-512), the authenticated-container check
 * (HMAC-SHA256 over the ciphertext, verified before anything is decrypted) and the counter-mode
 * decryption into stripped machine code. The derivation formula is identical to
 * {@link PayloadCipher}/{@code NativeRuntime}; only its <em>location</em> changes - recovering it now
 * means reversing this compiled stub rather than reading the loader. The stub ships in clear (it is
 * the one thing that must), so this raises the bar to native reverse-engineering; it is not a wall.
 * The optional {@code --native-key-password} secret is folded into the same derivation here, so a
 * passphrase build is additionally bound to an input that never ships in the artifact at all.
 *
 * <p>The crypto is plain C with no external dependency: self-contained FIPS 180-4 SHA-256/SHA-512 and
 * RFC 2104 HMAC-SHA256. It reads the ciphertext and key material through JNI, verifies the tag in
 * constant time, and decrypts into a caller-supplied off-heap direct buffer so the plaintext image
 * never lands on the Java heap where a dump could recover it.
 */
final class BootstrapStub {
    private BootstrapStub() {}

    static final String BINARY_WINDOWS = "bootstrap.dll";
    static final String BINARY_LINUX = "libbootstrap.so";
    static final String BINARY_MACOS = "libbootstrap.dylib";

    /** JNI export prefix ({@code Java_<mangled loader>_}) shared by the stub's entry points. */
    static String prefix(String loaderInternalName) {
        return "Java_" + loaderInternalName.replace("_", "_1").replace('/', '_') + "_";
    }

    /** The decrypt-to-buffer entry point, mangled to the per-build loader class name. */
    static String export(String loaderInternalName) {
        return prefix(loaderInternalName) + "bootstrap0";
    }

    static String source(String loaderInternalName) {
        return TEMPLATE.replace("$EXPORT$", export(loaderInternalName))
            .replace("$EXPORT2$", prefix(loaderInternalName) + "inmemory0");
    }

    /** The resource file name (per machine-platform directory) the stub is packaged under. */
    static String binary(NativeTarget target) {
        return switch (target) {
            case WINDOWS_X64, WINDOWS_ARM64 -> BINARY_WINDOWS;
            case LINUX_X64, LINUX_ARM64 -> BINARY_LINUX;
            case MACOS_X64, MACOS_ARM64 -> BINARY_MACOS;
        };
    }

    /**
     * The authenticated-container tag, computed on the build side to match the stub's own check
     * exactly. The MAC key is an independent SHA-512 derivation (same inputs as the payload key but a
     * distinct label, so the two keys never coincide); the tag is HMAC-SHA256 over the ciphertext,
     * i.e. encrypt-then-MAC. {@code seed} is the plain payload seed (the stub unmasks the stored one),
     * {@code passphrase} the optional out-of-artifact secret material or {@code null}.
     */
    static byte[] macTag(long seed, byte[] loaderHash, String targetKey, byte[] passphrase, byte[] ciphertext)
            throws IOException {
        try {
            MessageDigest derivation = MessageDigest.getInstance("SHA-512");
            // sizeof(MAC_LABEL) in C includes the trailing NUL; mirror it with an explicit NUL here.
            derivation.update((MAC_LABEL + '\0').getBytes(StandardCharsets.US_ASCII));
            byte[] seedBytes = new byte[8];
            for (int i = 0; i < 8; i++) seedBytes[i] = (byte) (seed >>> (8 * (7 - i)));  // big-endian
            derivation.update(seedBytes);
            derivation.update(loaderHash);
            if (passphrase != null) derivation.update(passphrase);
            byte[] digest = derivation.digest(targetKey.getBytes(StandardCharsets.UTF_8));
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(digest, 0, 32, "HmacSHA256"));
                return mac.doFinal(ciphertext);
            } finally {
                Arrays.fill(digest, (byte) 0);
            }
        } catch (GeneralSecurityException failure) {
            throw new IOException("Cannot compute payload MAC tag: " + failure.getMessage(), failure);
        }
    }

    private static final String MAC_LABEL = "Native Obfuscator payload MAC v1";

    private static final String TEMPLATE = """
        #define _GNU_SOURCE
        #include <jni.h>
        #include <stdint.h>
        #include <string.h>
        #include <stdlib.h>

        /* ---- FIPS 180-4 SHA-256 ---- */
        typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha256_ctx;

        static uint32_t ror32(uint32_t x, int c) { return (x >> c) | (x << (32 - c)); }

        static void sha256_init(sha256_ctx *c) {
            static const uint32_t iv[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
            memcpy(c->h, iv, sizeof(iv)); c->len = 0; c->n = 0;
        }

        static void sha256_block(sha256_ctx *c, const unsigned char *p) {
            static const uint32_t k[64] = {
                0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
                0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
                0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
                0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
                0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
                0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
                0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
                0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
            uint32_t w[64];
            for (int i = 0; i < 16; i++)
                w[i] = ((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|(uint32_t)p[4*i+3];
            for (int i = 16; i < 64; i++) {
                uint32_t s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15]>>3);
                uint32_t s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2]>>10);
                w[i] = w[i-16] + s0 + w[i-7] + s1;
            }
            uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],hh=c->h[7];
            for (int i = 0; i < 64; i++) {
                uint32_t S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
                uint32_t ch = (e & f) ^ (~e & g);
                uint32_t t1 = hh + S1 + ch + k[i] + w[i];
                uint32_t S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
                uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
                uint32_t t2 = S0 + maj;
                hh=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
            }
            c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=hh;
        }

        static void sha256_update(sha256_ctx *c, const void *data, size_t len) {
            const unsigned char *p = (const unsigned char *)data; c->len += (uint64_t)len * 8u;
            while (len) {
                size_t take = 64 - c->n; if (take > len) take = len;
                memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
                if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
            }
        }

        static void sha256_final(sha256_ctx *c, unsigned char out[32]) {
            uint64_t bits = c->len; unsigned char pad = 0x80;
            sha256_update(c, &pad, 1);
            unsigned char zero = 0; while (c->n != 56) sha256_update(c, &zero, 1);
            unsigned char lenbe[8]; for (int i = 0; i < 8; i++) lenbe[i] = (unsigned char)(bits >> (56 - 8*i));
            sha256_update(c, lenbe, 8);
            for (int i = 0; i < 8; i++) { out[4*i]=(unsigned char)(c->h[i]>>24); out[4*i+1]=(unsigned char)(c->h[i]>>16);
                out[4*i+2]=(unsigned char)(c->h[i]>>8); out[4*i+3]=(unsigned char)c->h[i]; }
        }

        /* ---- FIPS 180-4 SHA-512 ---- */
        typedef struct { uint64_t h[8]; uint64_t lenlo, lenhi; unsigned char buf[128]; size_t n; } sha512_ctx;

        static uint64_t ror64(uint64_t x, int c) { return (x >> c) | (x << (64 - c)); }

        static void sha512_init(sha512_ctx *c) {
            static const uint64_t iv[8] = {0x6a09e667f3bcc908ull,0xbb67ae8584caa73bull,0x3c6ef372fe94f82bull,
                0xa54ff53a5f1d36f1ull,0x510e527fade682d1ull,0x9b05688c2b3e6c1full,0x1f83d9abfb41bd6bull,0x5be0cd19137e2179ull};
            memcpy(c->h, iv, sizeof(iv)); c->lenlo = 0; c->lenhi = 0; c->n = 0;
        }

        static void sha512_block(sha512_ctx *c, const unsigned char *p) {
            static const uint64_t k[80] = {
                0x428a2f98d728ae22ull,0x7137449123ef65cdull,0xb5c0fbcfec4d3b2full,0xe9b5dba58189dbbcull,
                0x3956c25bf348b538ull,0x59f111f1b605d019ull,0x923f82a4af194f9bull,0xab1c5ed5da6d8118ull,
                0xd807aa98a3030242ull,0x12835b0145706fbeull,0x243185be4ee4b28cull,0x550c7dc3d5ffb4e2ull,
                0x72be5d74f27b896full,0x80deb1fe3b1696b1ull,0x9bdc06a725c71235ull,0xc19bf174cf692694ull,
                0xe49b69c19ef14ad2ull,0xefbe4786384f25e3ull,0x0fc19dc68b8cd5b5ull,0x240ca1cc77ac9c65ull,
                0x2de92c6f592b0275ull,0x4a7484aa6ea6e483ull,0x5cb0a9dcbd41fbd4ull,0x76f988da831153b5ull,
                0x983e5152ee66dfabull,0xa831c66d2db43210ull,0xb00327c898fb213full,0xbf597fc7beef0ee4ull,
                0xc6e00bf33da88fc2ull,0xd5a79147930aa725ull,0x06ca6351e003826full,0x142929670a0e6e70ull,
                0x27b70a8546d22ffcull,0x2e1b21385c26c926ull,0x4d2c6dfc5ac42aedull,0x53380d139d95b3dfull,
                0x650a73548baf63deull,0x766a0abb3c77b2a8ull,0x81c2c92e47edaee6ull,0x92722c851482353bull,
                0xa2bfe8a14cf10364ull,0xa81a664bbc423001ull,0xc24b8b70d0f89791ull,0xc76c51a30654be30ull,
                0xd192e819d6ef5218ull,0xd69906245565a910ull,0xf40e35855771202aull,0x106aa07032bbd1b8ull,
                0x19a4c116b8d2d0c8ull,0x1e376c085141ab53ull,0x2748774cdf8eeb99ull,0x34b0bcb5e19b48a8ull,
                0x391c0cb3c5c95a63ull,0x4ed8aa4ae3418acbull,0x5b9cca4f7763e373ull,0x682e6ff3d6b2b8a3ull,
                0x748f82ee5defb2fcull,0x78a5636f43172f60ull,0x84c87814a1f0ab72ull,0x8cc702081a6439ecull,
                0x90befffa23631e28ull,0xa4506cebde82bde9ull,0xbef9a3f7b2c67915ull,0xc67178f2e372532bull,
                0xca273eceea26619cull,0xd186b8c721c0c207ull,0xeada7dd6cde0eb1eull,0xf57d4f7fee6ed178ull,
                0x06f067aa72176fbaull,0x0a637dc5a2c898a6ull,0x113f9804bef90daeull,0x1b710b35131c471bull,
                0x28db77f523047d84ull,0x32caab7b40c72493ull,0x3c9ebe0a15c9bebcull,0x431d67c49c100d4cull,
                0x4cc5d4becb3e42b6ull,0x597f299cfc657e2aull,0x5fcb6fab3ad6faecull,0x6c44198c4a475817ull};
            uint64_t w[80];
            for (int i = 0; i < 16; i++) {
                w[i] = 0; for (int j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[8*i+j];
            }
            for (int i = 16; i < 80; i++) {
                uint64_t s0 = ror64(w[i-15],1) ^ ror64(w[i-15],8) ^ (w[i-15]>>7);
                uint64_t s1 = ror64(w[i-2],19) ^ ror64(w[i-2],61) ^ (w[i-2]>>6);
                w[i] = w[i-16] + s0 + w[i-7] + s1;
            }
            uint64_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],hh=c->h[7];
            for (int i = 0; i < 80; i++) {
                uint64_t S1 = ror64(e,14) ^ ror64(e,18) ^ ror64(e,41);
                uint64_t ch = (e & f) ^ (~e & g);
                uint64_t t1 = hh + S1 + ch + k[i] + w[i];
                uint64_t S0 = ror64(a,28) ^ ror64(a,34) ^ ror64(a,39);
                uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
                uint64_t t2 = S0 + maj;
                hh=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
            }
            c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=hh;
        }

        static void sha512_update(sha512_ctx *c, const void *data, size_t len) {
            const unsigned char *p = (const unsigned char *)data;
            uint64_t add = (uint64_t)len * 8u; if ((c->lenlo += add) < add) c->lenhi++;
            while (len) {
                size_t take = 128 - c->n; if (take > len) take = len;
                memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
                if (c->n == 128) { sha512_block(c, c->buf); c->n = 0; }
            }
        }

        static void sha512_final(sha512_ctx *c, unsigned char out[64]) {
            uint64_t lo = c->lenlo, hi = c->lenhi; unsigned char pad = 0x80;
            sha512_update(c, &pad, 1);
            unsigned char zero = 0; while (c->n != 112) sha512_update(c, &zero, 1);
            unsigned char lenbe[16];
            for (int i = 0; i < 8; i++) lenbe[i] = (unsigned char)(hi >> (56 - 8*i));
            for (int i = 0; i < 8; i++) lenbe[8+i] = (unsigned char)(lo >> (56 - 8*i));
            sha512_update(c, lenbe, 16);
            for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++)
                out[8*i+j] = (unsigned char)(c->h[i] >> (56 - 8*j));
        }

        /* ---- RFC 2104 HMAC-SHA256 ---- */
        static void hmac_sha256(const unsigned char *key, size_t keylen,
                                const unsigned char *msg, size_t msglen, unsigned char out[32]) {
            unsigned char k0[64]; memset(k0, 0, sizeof(k0));
            if (keylen > 64) { sha256_ctx t; sha256_init(&t); sha256_update(&t, key, keylen); sha256_final(&t, k0); }
            else memcpy(k0, key, keylen);
            unsigned char ipad[64], opad[64];
            for (int i = 0; i < 64; i++) { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }
            unsigned char inner[32];
            sha256_ctx c; sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, msg, msglen); sha256_final(&c, inner);
            sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
            memset(k0, 0, sizeof(k0)); memset(ipad, 0, sizeof(ipad)); memset(opad, 0, sizeof(opad));
        }

        /* label byte length includes the trailing NUL, matching the Java "...\\0" preimage */
        static void derive_key(const char *label, size_t label_len, const unsigned char *seed,
                               const unsigned char *loader_hash, const unsigned char *passphrase, size_t pplen,
                               const char *target_key, size_t tklen, unsigned char out[32]) {
            sha512_ctx c; sha512_init(&c);
            sha512_update(&c, label, label_len);
            sha512_update(&c, seed, 8);
            sha512_update(&c, loader_hash, 32);
            if (pplen) sha512_update(&c, passphrase, pplen);
            sha512_update(&c, target_key, tklen);
            unsigned char full[64]; sha512_final(&c, full);
            memcpy(out, full, 32); memset(full, 0, sizeof(full));
        }

        static void throw_link_error(JNIEnv *env, const char *message) {
            jclass error = (*env)->FindClass(env, "java/lang/UnsatisfiedLinkError");
            if (error != NULL) (*env)->ThrowNew(env, error, message);
        }

        JNIEXPORT void JNICALL $EXPORT$(JNIEnv *env, jclass cls, jbyteArray ciphertext,
                jbyteArray masked_seed, jbyteArray loader_hash, jbyteArray passphrase, jbyteArray mac_tag,
                jstring target_key, jobject out_buffer) {
            (void)cls;
            static const char PAYLOAD_LABEL[] = "Native Obfuscator payload v2";
            static const char MAC_LABEL[] = "Native Obfuscator payload MAC v1";

            jsize clen = (*env)->GetArrayLength(env, ciphertext);
            jsize slen = (*env)->GetArrayLength(env, masked_seed);
            jsize hlen = (*env)->GetArrayLength(env, loader_hash);
            jsize pplen = passphrase == NULL ? 0 : (*env)->GetArrayLength(env, passphrase);
            jsize taglen = (*env)->GetArrayLength(env, mac_tag);
            if (slen != 8 || hlen != 32 || taglen != 32) { throw_link_error(env, "Invalid native key material"); return; }

            void *out = (*env)->GetDirectBufferAddress(env, out_buffer);
            jlong outcap = (*env)->GetDirectBufferCapacity(env, out_buffer);
            if (out == NULL || outcap < clen) { throw_link_error(env, "Invalid native output buffer"); return; }

            jbyte *cbytes = (*env)->GetByteArrayElements(env, ciphertext, NULL);
            jbyte *mseed = (*env)->GetByteArrayElements(env, masked_seed, NULL);
            jbyte *lh = (*env)->GetByteArrayElements(env, loader_hash, NULL);
            jbyte *pp = pplen ? (*env)->GetByteArrayElements(env, passphrase, NULL) : NULL;
            jbyte *tag = (*env)->GetByteArrayElements(env, mac_tag, NULL);
            const char *tkey = (*env)->GetStringUTFChars(env, target_key, NULL);
            if (cbytes == NULL || mseed == NULL || lh == NULL || tag == NULL || tkey == NULL
                    || (pplen && pp == NULL)) {
                throw_link_error(env, "Cannot read native key material");
                goto release;
            }

            {
                size_t tklen = strlen(tkey);
                unsigned char seed[8];
                for (int i = 0; i < 8; i++) seed[i] = (unsigned char)(mseed[i] ^ lh[i]);
                unsigned char payload_key[32], mac_key[32];
                derive_key(PAYLOAD_LABEL, sizeof(PAYLOAD_LABEL), seed, (unsigned char *)lh,
                    (unsigned char *)pp, (size_t)pplen, tkey, tklen, payload_key);
                derive_key(MAC_LABEL, sizeof(MAC_LABEL), seed, (unsigned char *)lh,
                    (unsigned char *)pp, (size_t)pplen, tkey, tklen, mac_key);
                memset(seed, 0, sizeof(seed));

                /* Encrypt-then-MAC: authenticate the ciphertext before decrypting a single byte. */
                unsigned char computed[32];
                hmac_sha256(mac_key, 32, (const unsigned char *)cbytes, (size_t)clen, computed);
                memset(mac_key, 0, sizeof(mac_key));
                unsigned char diff = 0;
                for (int i = 0; i < 32; i++) diff |= (unsigned char)(computed[i] ^ (unsigned char)tag[i]);
                memset(computed, 0, sizeof(computed));
                if (diff != 0) {
                    memset(payload_key, 0, sizeof(payload_key));
                    throw_link_error(env, "Native payload authentication failed");
                    goto release;
                }

                /* Counter-mode keystream: block i = SHA-256(payload_key || little-endian64(i)). */
                unsigned char *dst = (unsigned char *)out;
                unsigned char counter[8], keystream[32];
                uint64_t block = 0;
                for (jsize offset = 0; offset < clen; offset += 32, block++) {
                    for (int i = 0; i < 8; i++) counter[i] = (unsigned char)(block >> (8 * i));
                    sha256_ctx c; sha256_init(&c);
                    sha256_update(&c, payload_key, 32);
                    sha256_update(&c, counter, 8);
                    sha256_final(&c, keystream);
                    jsize span = clen - offset; if (span > 32) span = 32;
                    for (jsize i = 0; i < span; i++)
                        dst[offset + i] = (unsigned char)(cbytes[offset + i] ^ keystream[i]);
                }
                memset(payload_key, 0, sizeof(payload_key));
                memset(keystream, 0, sizeof(keystream));
            }

        release:
            if (tkey != NULL) (*env)->ReleaseStringUTFChars(env, target_key, tkey);
            if (tag != NULL) (*env)->ReleaseByteArrayElements(env, mac_tag, tag, JNI_ABORT);
            if (pp != NULL) (*env)->ReleaseByteArrayElements(env, passphrase, pp, JNI_ABORT);
            if (lh != NULL) (*env)->ReleaseByteArrayElements(env, loader_hash, lh, JNI_ABORT);
            if (mseed != NULL) (*env)->ReleaseByteArrayElements(env, masked_seed, mseed, JNI_ABORT);
            if (cbytes != NULL) (*env)->ReleaseByteArrayElements(env, ciphertext, cbytes, JNI_ABORT);
        }

        /* ---- in-memory payload loading: no decrypted library on disk ---- */
        /* reflective_load maps the plaintext payload image into memory and returns an opaque module
           handle, or NULL to signal that the caller should fall back to the on-disk temp path. */
        #if defined(_WIN32)
        #include <windows.h>
        static void *reflective_load(const unsigned char *image, size_t len) {
            if (len < 0x40) return NULL;
            DWORD e_lfanew = *(DWORD *)(image + 0x3c);
            if ((size_t)e_lfanew + 0x108 > len) return NULL;
            const unsigned char *nt = image + e_lfanew;
            if (*(DWORD *)nt != 0x00004550u) return NULL;            /* "PE\\0\\0" */
            WORD nsec = *(WORD *)(nt + 6);
            WORD optsz = *(WORD *)(nt + 20);
            const unsigned char *opt = nt + 24;
            if (*(WORD *)opt != 0x20b) return NULL;                  /* PE32+ only */
            ULONGLONG want_base = *(ULONGLONG *)(opt + 24);
            DWORD size_image = *(DWORD *)(opt + 56);
            DWORD size_headers = *(DWORD *)(opt + 60);
            DWORD entry = *(DWORD *)(opt + 16);
            const unsigned char *dir = opt + 112;
            unsigned char *base = (unsigned char *)VirtualAlloc(NULL, size_image, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!base) return NULL;
            memcpy(base, image, size_headers);
            const unsigned char *sh = opt + optsz;
            for (int i = 0; i < nsec; i++) {
                const unsigned char *s = sh + i * 40;
                DWORD va = *(DWORD *)(s + 12), rawsz = *(DWORD *)(s + 16), rawptr = *(DWORD *)(s + 20);
                if (rawsz && (size_t)rawptr + rawsz <= len) memcpy(base + va, image + rawptr, rawsz);
            }
            ULONGLONG delta = (ULONGLONG)(uintptr_t)base - want_base;
            DWORD reloc_rva = *(DWORD *)(dir + 5 * 8), reloc_sz = *(DWORD *)(dir + 5 * 8 + 4);
            if (delta && reloc_rva) {
                unsigned char *p = base + reloc_rva, *end = p + reloc_sz;
                while (p + 8 <= end) {
                    DWORD page = *(DWORD *)p, blk = *(DWORD *)(p + 4);
                    if (blk < 8) break;
                    WORD *ent = (WORD *)(p + 8); int n = (int)((blk - 8) / 2);
                    for (int i = 0; i < n; i++) {
                        WORD type = (WORD)(ent[i] >> 12), off = (WORD)(ent[i] & 0xfff);
                        if (type == 10) *(ULONGLONG *)(base + page + off) += delta;   /* IMAGE_REL_BASED_DIR64 */
                    }
                    p += blk;
                }
            }
            DWORD imp_rva = *(DWORD *)(dir + 1 * 8);
            if (imp_rva) {
                unsigned char *imp = base + imp_rva;
                while (*(DWORD *)(imp + 12)) {
                    HMODULE h = LoadLibraryA((const char *)(base + *(DWORD *)(imp + 12)));
                    if (!h) { VirtualFree(base, 0, MEM_RELEASE); return NULL; }
                    DWORD oft = *(DWORD *)imp, ft = *(DWORD *)(imp + 16);
                    ULONGLONG *look = (ULONGLONG *)(base + (oft ? oft : ft));
                    ULONGLONG *slot = (ULONGLONG *)(base + ft);
                    for (; *look; look++, slot++) {
                        FARPROC fn = (*look & 0x8000000000000000ULL)
                            ? GetProcAddress(h, (LPCSTR)(ULONG_PTR)(*look & 0xffff))
                            : GetProcAddress(h, (const char *)(base + (*look & 0x7fffffffu) + 2));
                        if (!fn) { VirtualFree(base, 0, MEM_RELEASE); return NULL; }
                        *slot = (ULONGLONG)(uintptr_t)fn;
                    }
                    imp += 20;
                }
            }
            for (int i = 0; i < nsec; i++) {
                const unsigned char *s = sh + i * 40;
                DWORD va = *(DWORD *)(s + 12), vsz = *(DWORD *)(s + 8), ch = *(DWORD *)(s + 36);
                int x = (ch & 0x20000000) != 0, w = (ch & 0x80000000) != 0;
                DWORD prot = x ? (w ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ) : (w ? PAGE_READWRITE : PAGE_READONLY);
                DWORD old;
                if (vsz) VirtualProtect(base + va, vsz, prot, &old);
            }
            FlushInstructionCache(GetCurrentProcess(), base, size_image);
            DWORD exc_rva = *(DWORD *)(dir + 3 * 8), exc_sz = *(DWORD *)(dir + 3 * 8 + 4);
            if (exc_rva && exc_sz)
                RtlAddFunctionTable((PRUNTIME_FUNCTION)(base + exc_rva), exc_sz / 12u, (DWORD64)(uintptr_t)base);
            DWORD tls_rva = *(DWORD *)(dir + 9 * 8);
            if (tls_rva) {
                ULONGLONG cbs = *(ULONGLONG *)(base + tls_rva + 24);     /* AddressOfCallBacks */
                if (cbs) { ULONGLONG *cb = (ULONGLONG *)(uintptr_t)cbs;
                    for (; *cb; cb++) ((void (*)(void *, DWORD, void *))(uintptr_t)(*cb))(base, DLL_PROCESS_ATTACH, NULL); }
            }
            if (entry) {
                BOOL (*dllmain)(void *, DWORD, void *) = (BOOL (*)(void *, DWORD, void *))(base + entry);
                if (!dllmain(base, DLL_PROCESS_ATTACH, NULL)) { VirtualFree(base, 0, MEM_RELEASE); return NULL; }
            }
            return base;
        }
        static void *resolve_export(void *base_v, const char *want) {
            unsigned char *base = (unsigned char *)base_v;
            DWORD e_lfanew = *(DWORD *)(base + 0x3c);
            const unsigned char *dir = base + e_lfanew + 24 + 112;
            DWORD exp_rva = *(DWORD *)dir;
            if (!exp_rva) return NULL;
            unsigned char *ed = base + exp_rva;
            DWORD nnames = *(DWORD *)(ed + 24);
            DWORD *names = (DWORD *)(base + *(DWORD *)(ed + 32));
            WORD *ords = (WORD *)(base + *(DWORD *)(ed + 36));
            DWORD *funcs = (DWORD *)(base + *(DWORD *)(ed + 28));
            for (DWORD i = 0; i < nnames; i++)
                if (strcmp((const char *)(base + names[i]), want) == 0) return base + funcs[ords[i]];
            return NULL;
        }
        #elif defined(__linux__)
        #include <dlfcn.h>
        #include <unistd.h>
        #include <sys/syscall.h>
        static void *reflective_load(const unsigned char *image, size_t len) {
            long fd = syscall(SYS_memfd_create, "p", 1u /* MFD_CLOEXEC */);
            if (fd < 0) return NULL;
            size_t off = 0;
            while (off < len) {
                long w = write((int)fd, image + off, len - off);
                if (w <= 0) { close((int)fd); return NULL; }
                off += (size_t)w;
            }
            char path[48]; char *p = path; const char *pre = "/proc/self/fd/";
            while (*pre) *p++ = *pre++;
            char tmp[16]; int t = 0; int v = (int)fd;
            if (v == 0) tmp[t++] = '0';
            while (v) { tmp[t++] = (char)('0' + v % 10); v /= 10; }
            while (t) *p++ = tmp[--t];
            *p = 0;
            void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
            close((int)fd);
            return h;
        }
        static void *resolve_export(void *h, const char *want) { return dlsym(h, want); }
        #else
        static void *reflective_load(const unsigned char *image, size_t len) { (void)image; (void)len; return NULL; }
        static void *resolve_export(void *h, const char *want) { (void)h; (void)want; return NULL; }
        #endif

        /* Link the JVM's native methods to the in-memory payload's exports. */
        static int register_payload(JNIEnv *env, jclass loader, void *mod, const char *prefix) {
            char nm[320]; size_t pl = strlen(prefix);
            if (pl > 256) return 0;
            memcpy(nm, prefix, pl);
            strcpy(nm + pl, "register0");
            void *reg = resolve_export(mod, nm);
            if (!reg) return 0;
            JNINativeMethod m; m.name = (char *)"register0"; m.signature = (char *)"(Ljava/lang/Class;I[B[B)V"; m.fnPtr = reg;
            if ((*env)->RegisterNatives(env, loader, &m, 1) != 0) return 0;
            strcpy(nm + pl, "installStringShare0");
            void *iss = resolve_export(mod, nm);
            if (iss) {
                JNINativeMethod s; s.name = (char *)"installStringShare0"; s.signature = (char *)"([B[B)V"; s.fnPtr = iss;
                if ((*env)->RegisterNatives(env, loader, &s, 1) != 0) return 0;
            }
            return 1;
        }

        /* Decrypt and load the payload entirely in memory, then register its natives. Returns JNI_TRUE
           when the payload is live with nothing written to disk; JNI_FALSE tells Java to fall back to the
           temp-file path (platforms or inputs where in-memory loading is unavailable). */
        JNIEXPORT jboolean JNICALL $EXPORT2$(JNIEnv *env, jclass cls, jbyteArray ciphertext,
                jbyteArray masked_seed, jbyteArray loader_hash, jbyteArray passphrase, jbyteArray mac_tag,
                jstring target_key, jclass loader, jstring prefix_s) {
            (void)cls;
            static const char PAYLOAD_LABEL[] = "Native Obfuscator payload v2";
            static const char MAC_LABEL[] = "Native Obfuscator payload MAC v1";
            jsize clen = (*env)->GetArrayLength(env, ciphertext);
            jsize slen = (*env)->GetArrayLength(env, masked_seed);
            jsize hlen = (*env)->GetArrayLength(env, loader_hash);
            jsize pplen = passphrase == NULL ? 0 : (*env)->GetArrayLength(env, passphrase);
            jsize taglen = (*env)->GetArrayLength(env, mac_tag);
            if (slen != 8 || hlen != 32 || taglen != 32 || clen <= 0) return JNI_FALSE;
            unsigned char *plain = (unsigned char *)malloc((size_t)clen);
            if (!plain) return JNI_FALSE;
            jbyte *cbytes = (*env)->GetByteArrayElements(env, ciphertext, NULL);
            jbyte *mseed = (*env)->GetByteArrayElements(env, masked_seed, NULL);
            jbyte *lh = (*env)->GetByteArrayElements(env, loader_hash, NULL);
            jbyte *pp = pplen ? (*env)->GetByteArrayElements(env, passphrase, NULL) : NULL;
            jbyte *tag = (*env)->GetByteArrayElements(env, mac_tag, NULL);
            const char *tkey = (*env)->GetStringUTFChars(env, target_key, NULL);
            const char *prefix = (*env)->GetStringUTFChars(env, prefix_s, NULL);
            jboolean ok = JNI_FALSE;
            if (cbytes && mseed && lh && tag && tkey && prefix && (!pplen || pp)) {
                size_t tklen = strlen(tkey);
                unsigned char seed[8];
                for (int i = 0; i < 8; i++) seed[i] = (unsigned char)(mseed[i] ^ lh[i]);
                unsigned char pk[32], mk[32];
                derive_key(PAYLOAD_LABEL, sizeof(PAYLOAD_LABEL), seed, (unsigned char *)lh,
                    (unsigned char *)pp, (size_t)pplen, tkey, tklen, pk);
                derive_key(MAC_LABEL, sizeof(MAC_LABEL), seed, (unsigned char *)lh,
                    (unsigned char *)pp, (size_t)pplen, tkey, tklen, mk);
                unsigned char computed[32];
                hmac_sha256(mk, 32, (const unsigned char *)cbytes, (size_t)clen, computed);
                unsigned char diff = 0;
                for (int i = 0; i < 32; i++) diff |= (unsigned char)(computed[i] ^ (unsigned char)tag[i]);
                memset(mk, 0, sizeof(mk)); memset(computed, 0, sizeof(computed));
                if (diff == 0) {
                    unsigned char ctr[8], ks[32]; uint64_t blk = 0;
                    for (jsize off = 0; off < clen; off += 32, blk++) {
                        for (int i = 0; i < 8; i++) ctr[i] = (unsigned char)(blk >> (8 * i));
                        sha256_ctx c; sha256_init(&c);
                        sha256_update(&c, pk, 32); sha256_update(&c, ctr, 8); sha256_final(&c, ks);
                        jsize span = clen - off; if (span > 32) span = 32;
                        for (jsize i = 0; i < span; i++) plain[off + i] = (unsigned char)(cbytes[off + i] ^ ks[i]);
                    }
                    memset(ks, 0, sizeof(ks));
                    void *mod = reflective_load(plain, (size_t)clen);
                    if (mod && register_payload(env, loader, mod, prefix)) ok = JNI_TRUE;
                }
                memset(seed, 0, sizeof(seed)); memset(pk, 0, sizeof(pk));
            }
            memset(plain, 0, (size_t)clen); free(plain);
            if (prefix) (*env)->ReleaseStringUTFChars(env, prefix_s, prefix);
            if (tkey) (*env)->ReleaseStringUTFChars(env, target_key, tkey);
            if (tag) (*env)->ReleaseByteArrayElements(env, mac_tag, tag, JNI_ABORT);
            if (pp) (*env)->ReleaseByteArrayElements(env, passphrase, pp, JNI_ABORT);
            if (lh) (*env)->ReleaseByteArrayElements(env, loader_hash, lh, JNI_ABORT);
            if (mseed) (*env)->ReleaseByteArrayElements(env, masked_seed, mseed, JNI_ABORT);
            if (cbytes) (*env)->ReleaseByteArrayElements(env, ciphertext, cbytes, JNI_ABORT);
            return ok;
        }
        """;
}

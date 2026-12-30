package dev.nativeobfuscator;

import dev.nativeobfuscator.translate.AntiDebug;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Post-link static anti-tamper seal for linked native libraries (ELF64, PE32+, Mach-O 64).
 *
 * <p>The anti-debug codegen puts its detector functions in a dedicated code section and reserves an
 * eight-byte key slot holding a placeholder. The three section names (code, key, and the ChaCha
 * key-material section) are per-build, derived from the anti-debug seed by {@link AntiDebug#sections},
 * so no fixed section name recurs across builds; this pass re-derives the identical names. It reads the
 * freshly linked (and stripped) library, computes the FNV-1a of the code-section bytes exactly as the
 * runtime {@code NAME_integrity} routine does, and writes that hash into the key slot. When string
 * encryption is on it also XORs {@code expand(hash)} into every ChaCha key-material array in the
 * key-material section; the runtime folds the same expansion back in, so a static on-disk patch of any
 * detector changes the code section and the strings (and the integrity check) no longer match.
 *
 * <p>The three formats place the hashed bytes identically on disk and in memory: Linux (ELF, under
 * {@code -fPIC}) and Windows (PE) carry no load-time relocations in the detector code, and macOS keeps
 * it in read-only {@code __TEXT}. The pass is a no-op (returns {@code false}) when the sections are
 * absent — a non-anti-debug build, an unrecognised format, or (on macOS) a layout whose named sections
 * the linker folded away — so the runtime, still holding the placeholder, fails open rather than ever
 * killing a clean process. A <em>code-signed</em> Mach-O is also skipped: editing it would invalidate
 * the signature (Apple Silicon then refuses to load it), so the static seal is left for a build that
 * seals before signing, or re-signs afterwards; the in-memory self-scan still protects that build.
 */
final class TamperSeal {
    private static final long FNV_OFFSET = 0xcbf29ce484222325L;
    private static final long FNV_PRIME = 0x100000001b3L;
    /** Must match the placeholder in {@code AntiDebug}'s emitted {@code NAME_expected}. */
    private static final long PLACEHOLDER = 0xD15AB1ED1A9DEBA6L;
    /** The ChaCha key-material section holds arrays of 11 uint32 words (8 key + 3 nonce). */
    private static final int KEY_WORDS_STRIDE = 44;         // 11 * 4 bytes
    /** Odd multipliers expanding the 64-bit hash to eight key words; must match AntiDebug's NAME_fold_mul. */
    private static final long[] FOLD_MUL = {
        0x9E3779B97F4A7C15L, 0xC2B2AE3D27D4EB4FL, 0x165667B19E3779F9L, 0xD6E8FEB86659FD93L,
        0xA0761D6478BD642FL, 0xE7037ED1A0B428DBL, 0x8EBC6AF09C88C6E3L, 0x589965CC75374CC3L };

    private TamperSeal() {}

    /**
     * Bakes {@code FNV-1a(ndbgcode)} into the {@code ndbgkey} slot of a linked library and, when a
     * {@code ndbgsk} section is present, folds the hash into its key material.
     *
     * @return {@code true} if a value was baked, {@code false} if the sections were not found (or a
     *         signed Mach-O was skipped)
     * @throws IOException if the sections exist but are malformed (never for an ordinary build)
     */
    static boolean seal(Path library, long antiDebugSeed) throws IOException {
        AntiDebug.SectionNames sec = AntiDebug.sections(antiDebugSeed);
        byte[] image = Files.readAllBytes(library);
        if (isElf(image)) return sealElf(image, library, sec);
        if (isPe(image)) return sealPe(image, library, sec);
        if (isMachO(image)) return sealMacho(image, library, sec);
        return false;
    }

    // ---- ELF64 (Linux) -------------------------------------------------------------------------

    private static boolean isElf(byte[] image) {
        return image.length >= 64
            && image[0] == 0x7f && image[1] == 'E' && image[2] == 'L' && image[3] == 'F'
            && image[4] == 2 && image[5] == 1;             // ELFCLASS64 + little-endian
    }

    private static boolean sealElf(byte[] image, Path library, AntiDebug.SectionNames sec) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        long shoff = buf.getLong(0x28);
        int shentsize = buf.getShort(0x3a) & 0xffff;
        int shnum = buf.getShort(0x3c) & 0xffff;
        int shstrndx = buf.getShort(0x3e) & 0xffff;
        if (shoff <= 0 || shentsize < 64 || shnum == 0 || shstrndx >= shnum) return false;
        if (shoff + (long) shnum * shentsize > image.length) return false;

        long strHdr = shoff + (long) shstrndx * shentsize;
        long strOff = buf.getLong((int) (strHdr + 24));
        long strSize = buf.getLong((int) (strHdr + 32));

        long codeOff = -1, codeSize = 0, keyOff = -1, keySize = 0, skOff = -1, skSize = 0;
        for (int i = 0; i < shnum; i++) {
            long header = shoff + (long) i * shentsize;
            int nameIndex = buf.getInt((int) header);
            String name = cString(image, strOff, strSize, nameIndex);
            long off = buf.getLong((int) (header + 24));
            long size = buf.getLong((int) (header + 32));
            if (sec.code().equals(name)) { codeOff = off; codeSize = size; }
            else if (sec.key().equals(name)) { keyOff = off; keySize = size; }
            else if (sec.sk().equals(name)) { skOff = off; skSize = size; }
        }
        if (codeOff < 0 || keyOff < 0) return false;       // not an anti-debug build
        return bakeAndFold(image, library, codeOff, codeSize, keyOff, keySize, skOff, skSize);
    }

    // ---- PE32+ (Windows) -----------------------------------------------------------------------

    private static boolean isPe(byte[] image) {
        if (image.length < 0x40 || image[0] != 'M' || image[1] != 'Z') return false;
        int e = le32(image, 0x3c);
        return e > 0 && (long) e + 24 <= image.length
            && image[e] == 'P' && image[e + 1] == 'E' && image[e + 2] == 0 && image[e + 3] == 0;
    }

    /**
     * Seals a PE32+ image. Section bytes are located by raw file pointer, using each section's actual
     * {@code VirtualSize} (the meaningful content) rather than the file-aligned {@code SizeOfRawData},
     * so the hashed and folded ranges match exactly what the runtime reads from its mapped image.
     */
    private static boolean sealPe(byte[] image, Path library, AntiDebug.SectionNames sec) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int e = le32(image, 0x3c);
        int coff = e + 4;
        if ((long) coff + 20 > image.length) return false;
        int nsec = buf.getShort(coff + 2) & 0xffff;
        int sizeOpt = buf.getShort(coff + 16) & 0xffff;
        int opt = coff + 20;
        if ((long) opt + 2 > image.length || (long) opt + sizeOpt > image.length) return false;
        if ((buf.getShort(opt) & 0xffff) != 0x20b) return false;   // PE32+ (x86-64 / aarch64) only
        int sectab = opt + sizeOpt;
        if ((long) sectab + (long) nsec * 40 > image.length) return false;

        long codeOff = -1, codeSize = 0, keyOff = -1, keySize = 0, skOff = -1, skSize = 0;
        for (int s = 0; s < nsec; s++) {
            int header = sectab + s * 40;
            String name = fixedName(image, header, 8);     // IMAGE_SECTION_HEADER.Name[8]
            long vsize = buf.getInt(header + 8) & 0xffffffffL;
            long rawptr = buf.getInt(header + 20) & 0xffffffffL;
            if (sec.code().equals(name)) { codeOff = rawptr; codeSize = vsize; }
            else if (sec.key().equals(name)) { keyOff = rawptr; keySize = vsize; }
            else if (sec.sk().equals(name)) { skOff = rawptr; skSize = vsize; }
        }
        if (codeOff < 0 || keyOff < 0) return false;
        return bakeAndFold(image, library, codeOff, codeSize, keyOff, keySize, skOff, skSize);
    }

    // ---- Mach-O 64, little-endian (macOS) ------------------------------------------------------

    private static boolean isMachO(byte[] image) {
        return image.length >= 32 && le32(image, 0) == 0xFEEDFACF;  // MH_MAGIC_64, x86-64 / arm64
    }

    /**
     * Seals a 64-bit little-endian Mach-O. Returns {@code false} without touching the file when it
     * carries an {@code LC_CODE_SIGNATURE}: editing a signed image invalidates the (ad-hoc) signature,
     * which Apple Silicon then rejects, so the static seal is deferred to a seal-before-sign build.
     */
    private static boolean sealMacho(byte[] image, Path library, AntiDebug.SectionNames sec) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int ncmds = buf.getInt(16);
        if (ncmds < 0 || ncmds > 100_000) return false;
        int off = 32;                                       // sizeof(struct mach_header_64)
        long codeOff = -1, codeSize = 0, keyOff = -1, keySize = 0, skOff = -1, skSize = 0;
        boolean signed = false;
        for (int c = 0; c < ncmds; c++) {
            if ((long) off + 8 > image.length) return false;
            int cmd = buf.getInt(off);
            int cmdsize = buf.getInt(off + 4);
            if (cmdsize < 8 || (long) off + cmdsize > image.length) return false;
            if (cmd == 0x1d) signed = true;                 // LC_CODE_SIGNATURE
            if (cmd == 0x19) {                              // LC_SEGMENT_64
                if ((long) off + 72 > image.length) return false;
                int nsects = buf.getInt(off + 64);
                if (nsects < 0 || nsects > 10_000) return false;
                for (int s = 0; s < nsects; s++) {
                    int sh = off + 72 + s * 80;             // sizeof(struct section_64) == 80
                    if ((long) sh + 80 > image.length) return false;
                    String name = fixedName(image, sh, 16); // section_64.sectname[16]
                    long size = buf.getLong(sh + 40);
                    long sectoff = buf.getInt(sh + 48) & 0xffffffffL;
                    if (sec.code().equals(name)) { codeOff = sectoff; codeSize = size; }
                    else if (sec.key().equals(name)) { keyOff = sectoff; keySize = size; }
                    else if (sec.sk().equals(name)) { skOff = sectoff; skSize = size; }
                }
            }
            off += cmdsize;
        }
        if (codeOff < 0 || keyOff < 0) return false;        // sections folded away or not an anti-debug build
        if (signed) return false;                           // skip rather than break the signature
        return bakeAndFold(image, library, codeOff, codeSize, keyOff, keySize, skOff, skSize);
    }

    // ---- shared bake + fold --------------------------------------------------------------------

    private static boolean bakeAndFold(byte[] image, Path library, long codeOff, long codeSize,
                                       long keyOff, long keySize, long skOff, long skSize) throws IOException {
        if (keySize < 8)
            throw new IOException("anti-tamper key slot is " + keySize + " bytes, expected at least 8");
        if (codeSize <= 0 || codeOff < 0 || codeOff + codeSize > image.length)
            throw new IOException("anti-tamper code section out of range");
        if (keyOff < 0 || keyOff + 8 > image.length)
            throw new IOException("anti-tamper key section out of range");

        long hash = FNV_OFFSET;
        for (long p = codeOff; p < codeOff + codeSize; p++) {
            hash ^= image[(int) p] & 0xff;
            hash *= FNV_PRIME;
        }
        // If the real hash collides with the fail-open sentinel (p = 2^-64) the runtime would skip
        // the check; leave it baked anyway rather than corrupt the value — the build still runs, and
        // the string key-fold is skipped below to keep decryption working for that one build.
        ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN).putLong((int) keyOff, hash);
        if (skOff >= 0 && hash != PLACEHOLDER) foldStringKeys(image, skOff, skSize, hash);
        Files.write(library, image);
        return hash != PLACEHOLDER;
    }

    /**
     * XORs {@code expand(hash)} into the eight key words of every key-material array in the
     * {@code ndbgsk} section. The runtime folds the same expansion back in, so an intact build
     * recovers the real ChaCha key and a patched detector section (different hash) does not. Any
     * trailing alignment padding the linker added past the last array is ignored.
     */
    private static void foldStringKeys(byte[] image, long off, long size, long hash) throws IOException {
        if (size < KEY_WORDS_STRIDE || off < 0 || off + size > image.length)
            throw new IOException("anti-tamper key-material section out of range");
        long entries = size / KEY_WORDS_STRIDE;
        int[] fold = new int[8];
        for (int i = 0; i < 8; i++) fold[i] = (int) ((hash * FOLD_MUL[i]) >>> 32);
        for (long k = 0; k < entries; k++) {
            long entry = off + k * KEY_WORDS_STRIDE;
            for (int i = 0; i < 8; i++) {                   // first 8 words only; leave the 3 nonce words
                int at = (int) (entry + 4L * i);
                int word = (image[at] & 0xff) | (image[at + 1] & 0xff) << 8
                    | (image[at + 2] & 0xff) << 16 | (image[at + 3] & 0xff) << 24;
                word ^= fold[i];
                image[at] = (byte) word;
                image[at + 1] = (byte) (word >>> 8);
                image[at + 2] = (byte) (word >>> 16);
                image[at + 3] = (byte) (word >>> 24);
            }
        }
    }

    private static int le32(byte[] image, int off) {
        return (image[off] & 0xff) | (image[off + 1] & 0xff) << 8
            | (image[off + 2] & 0xff) << 16 | (image[off + 3] & 0xff) << 24;
    }

    /** A fixed-width section name (PE {@code Name[8]}, Mach-O {@code sectname[16]}), trimmed at NUL. */
    private static String fixedName(byte[] image, int start, int width) {
        if (start < 0 || (long) start + width > image.length) return "";
        int end = start;
        while (end < start + width && image[end] != 0) end++;
        return new String(image, start, end - start, StandardCharsets.US_ASCII);
    }

    private static String cString(byte[] image, long base, long size, int index) {
        if (index < 0 || index >= size) return "";
        long start = base + index;
        if (start < 0 || start >= image.length) return "";
        int end = (int) start;
        while (end < image.length && image[end] != 0) end++;
        return new String(image, (int) start, end - (int) start, StandardCharsets.US_ASCII);
    }
}

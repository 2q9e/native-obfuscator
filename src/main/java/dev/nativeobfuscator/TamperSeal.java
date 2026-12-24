package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Post-link static anti-tamper seal for Linux ELF64 libraries.
 *
 * <p>The anti-debug codegen puts its detector functions in a dedicated {@code ndbgcode} section and
 * reserves an eight-byte {@code ndbgkey} slot holding a placeholder. This pass reads the freshly
 * linked (and stripped) library, computes the FNV-1a of the {@code ndbgcode} bytes exactly as the
 * runtime {@code NAME_integrity} routine does, and writes that hash into {@code ndbgkey}. At run time
 * a static on-disk patch of any detector changes {@code ndbgcode}, so the recomputed hash no longer
 * matches the baked value and the process terminates.
 *
 * <p>Under {@code -fPIC} the section's bytes are identical on disk and in memory, so a clean build
 * matches exactly. The pass is a no-op (returns {@code false}) when the sections are absent — a
 * non-anti-debug build, a non-Linux format, or a layout it does not recognise — so the runtime, which
 * still holds the placeholder, simply fails open rather than ever killing a clean process.
 */
final class TamperSeal {
    private static final long FNV_OFFSET = 0xcbf29ce484222325L;
    private static final long FNV_PRIME = 0x100000001b3L;
    /** Must match the placeholder in {@code AntiDebug}'s emitted {@code NAME_expected}. */
    private static final long PLACEHOLDER = 0xD15AB1ED1A9DEBA6L;
    private static final String CODE_SECTION = "ndbgcode";
    private static final String KEY_SECTION = "ndbgkey";

    private TamperSeal() {}

    /**
     * Bakes {@code FNV-1a(ndbgcode)} into the {@code ndbgkey} slot of a linked ELF64 library.
     *
     * @return {@code true} if a value was baked, {@code false} if the sections were not found
     * @throws IOException if the sections exist but are malformed (never for an ordinary build)
     */
    static boolean seal(Path library) throws IOException {
        byte[] image = Files.readAllBytes(library);
        if (image.length < 64
                || image[0] != 0x7f || image[1] != 'E' || image[2] != 'L' || image[3] != 'F')
            return false;
        if (image[4] != 2 || image[5] != 1) return false;      // ELFCLASS64 + little-endian only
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

        long codeOff = -1, codeSize = 0, keyOff = -1, keySize = 0;
        for (int i = 0; i < shnum; i++) {
            long header = shoff + (long) i * shentsize;
            int nameIndex = buf.getInt((int) header);
            String name = cString(image, strOff, strSize, nameIndex);
            long off = buf.getLong((int) (header + 24));
            long size = buf.getLong((int) (header + 32));
            if (CODE_SECTION.equals(name)) { codeOff = off; codeSize = size; }
            else if (KEY_SECTION.equals(name)) { keyOff = off; keySize = size; }
        }
        if (codeOff < 0 || keyOff < 0) return false;           // not an anti-debug build

        if (keySize != 8)
            throw new IOException(KEY_SECTION + " is " + keySize + " bytes, expected 8");
        if (codeSize <= 0 || codeOff + codeSize > image.length)
            throw new IOException(CODE_SECTION + " section out of range");
        if (keyOff + 8 > image.length)
            throw new IOException(KEY_SECTION + " section out of range");

        long hash = FNV_OFFSET;
        for (long p = codeOff; p < codeOff + codeSize; p++) {
            hash ^= image[(int) p] & 0xff;
            hash *= FNV_PRIME;
        }
        // If the real hash collides with the fail-open sentinel (p = 2^-64) the runtime would skip
        // the check; leave it baked anyway rather than corrupt the value — the build still runs.
        buf.putLong((int) keyOff, hash);
        Files.write(library, image);
        return hash != PLACEHOLDER;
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

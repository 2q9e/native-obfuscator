package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.Consumer;

public final class MachOImageTest {
    private static final String BINDING = ".noab";
    private static final String UTILITY = ".nou123";
    private static final String EXPORT = "Java_test_register";
    private static final byte[] ANCHOR = {1, 2, 3, 4};

    private static final int TEXT = 32;
    private static final int CODE = TEXT + 72;
    private static final int READ_ONLY = CODE + 80;
    private static final int DATA = READ_ONLY + 72;
    private static final int LINKEDIT = DATA + 80;
    private static final int EXPORT_COMMAND = LINKEDIT + 72;

    private static final int CODE_OFFSET = 0x400;
    private static final int DATA_OFFSET = 0x1000;
    private static final int EXPORT_OFFSET = 0x2000;
    private static final int EXPORT_EDGE_OFFSET = EXPORT_OFFSET + 2 + EXPORT.length() + 2;
    private static final int EXPORT_TERMINAL_FLAGS = EXPORT_EDGE_OFFSET + 2;

    private MachOImageTest() {}

    public static void main(String[] args) throws IOException {
        NativeTarget target = NativeTarget.MACOS_X64;
        byte[] x64 = image(0x01000007, false);
        byte[] arm64 = image(0x0100000c, true);
        accept(x64, target);
        accept(arm64, NativeTarget.MACOS_ARM64);
        reject(arm64, target, "wrong architecture");
        reject(Arrays.copyOf(x64, EXPORT_COMMAND + 7), target, "truncated command table");
        reject(Arrays.copyOf(x64, x64.length - 1), target, "truncated mapped segment");
        reject(x64, target, "object instead of dylib", image -> image.putInt(12, 1));
        reject(x64, target, "invalid command size", image -> image.putInt(TEXT + 4, 12));
        reject(x64, target, "overlapping virtual segments", image -> image.putLong(READ_ONLY + 24, 8));
        reject(x64, target, "overlapping file-backed segments", image -> image.putLong(READ_ONLY + 40, 0));
        reject(x64, target, "high virtual-memory segment mapping", image -> image.putInt(READ_ONLY + 68, 1));
        reject(x64, target, "read-only segment admits writes", image -> image.putInt(READ_ONLY + 56, 3));
        reject(x64, target, "binding segment is executable", image -> image.putInt(READ_ONLY + 60, 5));
        reject(x64, target, "section segment disagrees", image -> image.put(DATA + 16, (byte) 'x'));
        reject(x64, target, "section offset disagrees", image -> image.putInt(DATA + 48, DATA_OFFSET + 1));
        reject(x64, target, "section virtual range overflows", image -> image.putLong(DATA + 40, Long.MAX_VALUE));
        reject(x64, target, "zero-fill binding", image -> image.putInt(DATA + 64, 1));
        reject(x64, target, "relocated binding", image -> image.putInt(DATA + 60, 1));
        reject(x64, target, "binding advertises external relocations", image -> image.putInt(DATA + 64, 0x200));
        reject(x64, target, "binding contents changed", image -> image.put(DATA_OFFSET, (byte) 0));
        reject(x64, target, "utility code lost instruction attributes", image -> image.putInt(CODE + 64, 0));
        reject(x64, target, "utility code mapping is writable", image -> image.putInt(TEXT + 56, 7));
        reject(x64, target, "utility code mapping is not executable", image -> image.putInt(TEXT + 60, 1));
        reject(x64, target, "export trie points outside linkedit", image -> image.putInt(EXPORT_COMMAND + 8, DATA_OFFSET));
        reject(x64, target, "export trie edge loops to root", image -> image.put(EXPORT_EDGE_OFFSET, (byte) 0));
        reject(x64, target, "re-export instead of native definition", image -> image.put(EXPORT_TERMINAL_FLAGS, (byte) 8));
        reject(x64, target, "export points to data", image -> image.put(EXPORT_TERMINAL_FLAGS + 2, (byte) 0x20));
        reject(x64, target, "missing export", image -> image.put(EXPORT_OFFSET + 2, (byte) 'x'));

        String digest = NativeImage.executableSha256(x64, target);
        byte[] dataChanged = x64.clone();
        dataChanged[DATA_OFFSET] ^= 0x40;
        if (!NativeImage.executableSha256(dataChanged, target).equals(digest))
            throw new AssertionError("Non-executable payload changed the code digest");
        byte[] codeChanged = x64.clone();
        codeChanged[CODE_OFFSET] ^= 0x40;
        if (NativeImage.executableSha256(codeChanged, target).equals(digest))
            throw new AssertionError("Executable mutation did not change the code digest");
        System.out.println("Mach-O image checks passed");
    }

    private static void accept(byte[] bytes, NativeTarget target) throws IOException {
        NativeImage.requireReadOnlySection(bytes, target, BINDING, ANCHOR);
        if (NativeImage.requireCodeSection(bytes, target, UTILITY) != 16
            || NativeImage.executableBytes(bytes, target) != 16)
            throw new AssertionError("Incorrect code size");
        NativeExports.requireFunction(bytes, target, EXPORT);
    }

    private static void reject(byte[] original, NativeTarget target, String detail, Consumer<ByteBuffer> change)
            throws IOException {
        byte[] bytes = original.clone();
        change.accept(ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN));
        reject(bytes, target, detail);
    }

    private static void reject(byte[] bytes, NativeTarget target, String detail) throws IOException {
        try {
            accept(bytes, target);
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Accepted Mach-O image with " + detail);
    }

    private static byte[] image(int cpu, boolean legacyExportCommand) {
        var image = ByteBuffer.allocate(EXPORT_OFFSET + 0x100).order(ByteOrder.LITTLE_ENDIAN);
        int exportCommandLength = legacyExportCommand ? 48 : 16;
        image.putInt(0, 0xfeedfacf).putInt(4, cpu).putInt(12, 6).putInt(16, 4)
            .putInt(20, EXPORT_COMMAND + exportCommandLength - TEXT);
        segment(image, TEXT, "__TEXT", 0, 0, 0x1000, 5, 1);
        codeOrData(image, CODE, UTILITY, "__TEXT", CODE_OFFSET, 16, 0x80000400);
        image.put(CODE_OFFSET, (byte) 0xc3);
        segment(image, READ_ONLY, "__NOBIND", DATA_OFFSET, DATA_OFFSET, 0x1000, 1, 1);
        codeOrData(image, DATA, BINDING, "__NOBIND", DATA_OFFSET, ANCHOR.length, 0);
        image.position(DATA_OFFSET).put(ANCHOR);
        segment(image, LINKEDIT, "__LINKEDIT", EXPORT_OFFSET, EXPORT_OFFSET, 0x100, 1, 0);
        image.putInt(EXPORT_COMMAND, legacyExportCommand ? 0x80000022 : 0x80000033)
            .putInt(EXPORT_COMMAND + 4, exportCommandLength)
            .putInt(EXPORT_COMMAND + exportCommandLength - 8, EXPORT_OFFSET)
            .putInt(EXPORT_COMMAND + exportCommandLength - 4, EXPORT_TERMINAL_FLAGS + 4 - EXPORT_OFFSET);
        image.position(EXPORT_OFFSET).put((byte) 0).put((byte) 1);
        image.put(("_" + EXPORT).getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        image.put((byte) (EXPORT_EDGE_OFFSET + 1 - EXPORT_OFFSET));
        image.put((byte) 3).put((byte) 0).put((byte) 0x80).put((byte) 8).put((byte) 0);
        return image.array();
    }

    private static void segment(ByteBuffer image, int start, String name, int address, int offset,
                                int size, int permissions, int sections) {
        image.putInt(start, 0x19).putInt(start + 4, 72 + 80 * sections);
        image.position(start + 8).put(name.getBytes(StandardCharsets.US_ASCII));
        image.putLong(start + 24, address).putLong(start + 32, size)
            .putLong(start + 40, offset).putLong(start + 48, size)
            .putInt(start + 56, permissions).putInt(start + 60, permissions).putInt(start + 64, sections);
    }

    private static void codeOrData(ByteBuffer image, int start, String name, String segment, int offset,
                                   int size, int flags) {
        image.position(start).put(name.getBytes(StandardCharsets.US_ASCII));
        image.position(start + 16).put(segment.getBytes(StandardCharsets.US_ASCII));
        image.putLong(start + 32, offset).putLong(start + 40, size).putInt(start + 48, offset).putInt(start + 64, flags);
    }
}

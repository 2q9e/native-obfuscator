package dev.nativeobfuscator;

import java.io.IOException;
import org.objectweb.asm.ClassReader;

final class ClassEntry {
    private ClassEntry() {}

    static String logicalPath(String entry) {
        String nested = ApplicationArchives.nestedClassPath(entry);
        return nested == null ? MultiReleaseArchive.logicalPath(entry, true) : nested;
    }

    private static boolean hasHeader(byte[] bytes) {
        return bytes.length >= 10 && (bytes[0] & 255) == 0xca && (bytes[1] & 255) == 0xfe
            && (bytes[2] & 255) == 0xba && (bytes[3] & 255) == 0xbe;
    }

    static ClassReader read(String entry, byte[] bytes) throws IOException {
        if (!hasHeader(bytes)) throw new IOException("Invalid classfile header: " + entry);
        try {
            var reader = new ClassReader(bytes);
            reader.getClassName();
            return reader;
        } catch (RuntimeException unreadable) {
            throw new IOException("Invalid or unsupported classfile " + entry, unreadable);
        }
    }

    static ClassReader matching(String entry, String path, byte[] bytes) throws IOException {
        var reader = read(entry, bytes);
        return (reader.getClassName() + ".class").equals(path) ? reader : null;
    }
}

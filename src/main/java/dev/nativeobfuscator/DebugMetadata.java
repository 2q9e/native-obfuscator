package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.RecordComponentVisitor;

import static org.objectweb.asm.Opcodes.ASM9;

final class DebugMetadata {
    private static final String MANIFEST_PATH = "META-INF/MANIFEST.MF";
    private static final List<Attributes.Name> BUILD_PROVENANCE = List.of(
        "Created-By", "Built-By", "Build-Jdk", "Build-Jdk-Spec", "Build-Path", "Build-Directory"
    ).stream().map(Attributes.Name::new).toList();
    private static final String GRADLE_CACHE = "previous-compilation-data.bin";
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final String KOTLIN_SOURCE_MAP = "Lkotlin/jvm/internal/SourceDebugExtension;";

    private DebugMetadata() {}

    static Map<String, byte[]> strip(Map<String, byte[]> files) throws IOException {
        return strip(files, false);
    }

    static Map<String, byte[]> strip(Map<String, byte[]> files, boolean strictPaths) throws IOException {
        var fabric = FabricExclusions.from(files);
        var result = new LinkedHashMap<String, byte[]>();
        for (var file : files.entrySet()) {
            String name = file.getKey();
            if (isGradleCache(name)) continue;
            byte[] bytes = file.getValue();
            if (strictPaths) {
                if (name.endsWith("/")) {
                    if (bytes.length != 0) throw new IOException("Strict path cleanup found a directory entry with data");
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".jar") || lower.endsWith(".zip"))
                    throw new IOException("Strict path cleanup requires nested archives to be handled separately");
                if (lower.startsWith("meta-inf/synthetic-decoy--") || lower.startsWith("meta-inf/native-obfuscator/"))
                    throw new IOException("Run strict path cleanup on the input JAR before adding native libraries or decoys");
                if (name.equalsIgnoreCase(MANIFEST_PATH)) bytes = stripManifestProvenance(bytes);
            }
            if (name.endsWith(".class")) bytes = stripClass(name, bytes, fabric, strictPaths);
            result.put(name, bytes);
        }
        return result;
    }

    private static byte[] stripManifestProvenance(byte[] bytes) throws IOException {
        var manifest = new Manifest(new ByteArrayInputStream(bytes));
        boolean removed = false;
        for (Attributes.Name attribute : BUILD_PROVENANCE)
            removed |= manifest.getMainAttributes().remove(attribute) != null;
        if (!removed) return bytes;
        var output = new ByteArrayOutputStream(bytes.length);
        manifest.write(output);
        return output.toByteArray();
    }

    static boolean isGradleCache(String name) {
        String leaf = name.substring(name.lastIndexOf('/') + 1);
        return leaf.toLowerCase(Locale.ROOT).equals(GRADLE_CACHE);
    }

    static byte[] stripClass(String name, byte[] bytes, Map<String, String> fabric) throws IOException {
        return stripClass(name, bytes, fabric, false);
    }

    private static byte[] stripClass(String name, byte[] bytes, Map<String, String> fabric, boolean strictPaths)
            throws IOException {
        ClassReader reader;
        var writer = new ClassWriter(0);
        DebugFilter filter;
        try {
            reader = new ClassReader(bytes);
            filter = new DebugFilter(writer, fabric.getOrDefault(reader.getClassName(), "").startsWith("Mixin"));
            reader.accept(filter, 0);
        } catch (RuntimeException failure) {
            throw new IOException("Invalid class metadata in " + name, failure);
        }

        if (filter.customAttributes) {
            if (strictPaths)
                throw new IOException("Strict path cleanup cannot compact the constant pool of class " + name
                    + " because it contains a custom attribute");
            try {
                // Opaque attributes may contain constant pool indices or code offsets.
                return new AttributeFilter(reader, bytes, filter.keepLocals).strip();
            } catch (IOException | RuntimeException failure) {
                throw new IOException("Invalid class metadata in " + name, failure);
            }
        }

        try {
            return writer.toByteArray();
        } catch (RuntimeException failure) {
            throw new IOException("Invalid class metadata in " + name, failure);
        }
    }

    private static final class DebugFilter extends ClassVisitor {
        private boolean keepLocals;
        private boolean customAttributes;

        DebugFilter(ClassWriter writer, boolean keepLocals) {
            super(ASM9, writer);
            this.keepLocals = keepLocals;
        }

        @Override
        public void visitSource(String source, String debug) {}

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            // ASM visits class annotations before methods.
            keepLocals |= MIXIN.equals(descriptor);
            if (!visible && KOTLIN_SOURCE_MAP.equals(descriptor)) return null;
            return super.visitAnnotation(descriptor, visible);
        }

        @Override
        public void visitAttribute(Attribute attribute) {
            customAttributes = true;
        }

        @Override
        public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
            return new FieldVisitor(ASM9, super.visitField(access, name, descriptor, signature, value)) {
                @Override
                public void visitAttribute(Attribute attribute) {
                    customAttributes = true;
                }
            };
        }

        @Override
        public RecordComponentVisitor visitRecordComponent(String name, String descriptor, String signature) {
            return new RecordComponentVisitor(ASM9, super.visitRecordComponent(name, descriptor, signature)) {
                @Override
                public void visitAttribute(Attribute attribute) {
                    customAttributes = true;
                }
            };
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                         String[] exceptions) {
            return new MethodVisitor(ASM9, super.visitMethod(access, name, descriptor, signature, exceptions)) {
                @Override
                public void visitAttribute(Attribute attribute) {
                    customAttributes = true;
                }

                @Override
                public void visitLineNumber(int line, Label start) {}

                @Override
                public void visitLocalVariable(String name, String descriptor, String signature, Label start,
                                               Label end, int index) {
                    if (keepLocals) super.visitLocalVariable(name, descriptor, signature, start, end, index);
                }
            };
        }
    }

    private static final class AttributeFilter {
        private final ClassReader reader;
        private final byte[] bytes;
        private final boolean keepLocals;
        private final char[] buffer;
        private int cursor;

        AttributeFilter(ClassReader reader, byte[] bytes, boolean keepLocals) {
            this.reader = reader;
            this.bytes = bytes;
            this.keepLocals = keepLocals;
            buffer = new char[reader.getMaxStringLength()];
        }

        byte[] strip() throws IOException {
            var output = new ByteArrayOutputStream(bytes.length);
            try (var out = new DataOutputStream(output)) {
                cursor = reader.header + 6;
                cursor += 2 + 2 * reader.readUnsignedShort(cursor);
                out.write(bytes, 0, cursor);
                members(out, false);
                members(out, true);
                attributes(out, false, false);
                if (cursor != bytes.length) throw new IOException("Trailing bytes after class attributes");
            }
            return output.toByteArray();
        }

        private int count() {
            int count = reader.readUnsignedShort(cursor);
            cursor += 2;
            return count;
        }

        private void members(DataOutputStream out, boolean methods) throws IOException {
            int members = count();
            out.writeShort(members);
            for (int i = 0; i < members; i++) {
                out.write(bytes, cursor, 6);
                cursor += 6;
                attributes(out, methods, false);
            }
        }

        private void attributes(DataOutputStream out, boolean methods, boolean code) throws IOException {
            int total = count();
            int retained = 0;
            var filtered = new ByteArrayOutputStream();
            try (var body = new DataOutputStream(filtered)) {
                for (int i = 0; i < total; i++) {
                    int start = cursor;
                    String name = reader.readUTF8(start, buffer);
                    int size = reader.readInt(start + 2);
                    int end = Math.addExact(start + 6, size);
                    if (size < 0 || end > bytes.length) throw new IOException("Invalid attribute length");
                    cursor = start + 6;
                    boolean drop = code
                        ? name.equals("LineNumberTable") || !keepLocals
                            && (name.equals("LocalVariableTable") || name.equals("LocalVariableTypeTable"))
                        : name.equals("SourceFile") || name.equals("SourceDebugExtension");
                    if (!drop) {
                        retained++;
                        if (methods && name.equals("Code")) {
                            byte[] replacement = code(end);
                            body.writeShort(reader.readUnsignedShort(start));
                            body.writeInt(replacement.length);
                            body.write(replacement);
                        } else {
                            body.write(bytes, start, 6 + size);
                        }
                    }
                    cursor = end;
                }
            }
            out.writeShort(retained);
            filtered.writeTo(out);
        }

        private byte[] code(int end) throws IOException {
            int start = cursor;
            cursor = Math.addExact(cursor + 8, reader.readInt(cursor + 4));
            cursor += 2 + 8 * reader.readUnsignedShort(cursor);
            var body = new ByteArrayOutputStream();
            try (var out = new DataOutputStream(body)) {
                out.write(bytes, start, cursor - start);
                attributes(out, false, true);
                if (cursor != end) throw new IOException("Invalid Code attribute length");
            }
            return body.toByteArray();
        }
    }
}

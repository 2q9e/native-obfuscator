package dev.nativeobfuscator;

import java.io.IOException;
import java.io.ObjectStreamClass;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;

/** Compares the static calculation to the JVM on fixture classes. */
public final class SerialUidChecks {
    public static void main(String[] args) throws Exception {
        URL[] classes = {Path.of(args[0]).toUri().toURL()};
        try (var loader = new URLClassLoader(classes, ClassLoader.getPlatformClassLoader())) {
            for (String nested : new String[]{"DefaultPrivate", "Inherited", "PlatformDefault", "PlatformInherited",
                    "ExternalValue", "UidShape", "Marker"}) {
                String type = "SerializationCoverage$" + nested;
                Long calculated = SerialUid.defaultValue(read(loader, type));
                long expected = ObjectStreamClass.lookup(loader.loadClass(type)).getSerialVersionUID();
                if (calculated == null || calculated != expected)
                    throw new AssertionError(type + ": calculated " + calculated + ", expected " + expected);
            }

            reject(read(loader, "SerializationCoverage$ConflictingUid"));
            reject(read(loader, "SerializationCoverage$Explicit"));
            reject(read(loader, "SerializationCoverage$RecordValue"));
            ClassNode duplicateFields = read(loader, "SerializationCoverage$DefaultPrivate");
            duplicateFields.fields.add(new FieldNode(0, "value", "J", null, null));
            reject(duplicateFields);
            ClassNode duplicateSelf = read(loader, "SerializationCoverage$UidShape");
            var self = duplicateSelf.innerClasses.stream().filter(inner -> duplicateSelf.name.equals(inner.name))
                .findFirst().orElseThrow();
            duplicateSelf.innerClasses.add(self);
            reject(duplicateSelf);
        }
    }

    private static ClassNode read(ClassLoader loader, String type) throws IOException {
        var node = new ClassNode();
        try (var input = loader.getResourceAsStream(type + ".class")) {
            if (input == null) throw new IOException("Missing fixture " + type);
            new ClassReader(input).accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        }
        return node;
    }

    private static void reject(ClassNode node) {
        if (SerialUid.defaultValue(node) != null) throw new AssertionError("Unexpected UID for " + node.name);
    }
}

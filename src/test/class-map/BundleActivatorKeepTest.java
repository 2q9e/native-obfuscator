package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.objectweb.asm.ClassWriter;

import static org.objectweb.asm.Opcodes.ACC_PUBLIC;
import static org.objectweb.asm.Opcodes.ACC_SUPER;
import static org.objectweb.asm.Opcodes.V1_8;

/**
 * A class map must not rename the class named by the OSGi Bundle-Activator manifest header; the manifest
 * is preserved verbatim and would otherwise point at a missing class (#7).
 */
public final class BundleActivatorKeepTest {
    public static void main(String[] args) throws Exception {
        // Renaming the Bundle-Activator owner is rejected.
        var aliases = Map.of("demo/Activator", "demo/Renamed");
        try {
            ClassPaths.remap(jar("Bundle-Activator: demo.Activator\r\n"), aliases, ApplicationProfile.JAVA);
            throw new AssertionError("Bundle-Activator rename should be rejected");
        } catch (java.io.IOException expected) {
            check(expected.getMessage().contains("externally registered"), expected.getMessage());
        }

        // Without the header the same class may be renamed.
        var remapped = ClassPaths.remap(jar(""), aliases, ApplicationProfile.JAVA);
        check(remapped.containsKey("demo/Renamed.class"), "unregistered class should rename");
        check(!remapped.containsKey("demo/Activator.class"), "old name should be gone after rename");

        System.out.println("BundleActivatorKeepTest OK");
    }

    private static Map<String, byte[]> jar(String extraHeader) {
        var files = new LinkedHashMap<String, byte[]>();
        files.put("META-INF/MANIFEST.MF",
            ("Manifest-Version: 1.0\r\n" + extraHeader + "\r\n").getBytes(StandardCharsets.UTF_8));
        files.put("demo/Activator.class", clazz("demo/Activator"));
        return files;
    }

    private static byte[] clazz(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V1_8, ACC_PUBLIC | ACC_SUPER, internalName, null, "java/lang/Object", null);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

package dev.nativeobfuscator;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassWriter;

import static org.objectweb.asm.Opcodes.ACC_ABSTRACT;
import static org.objectweb.asm.Opcodes.ACC_PRIVATE;
import static org.objectweb.asm.Opcodes.ACC_PUBLIC;
import static org.objectweb.asm.Opcodes.V1_8;

/**
 * A preserved launcher class must block a rename of a type it names only in a declaration descriptor
 * (an unused field, a method parameter or return, including reference arrays), not just via an
 * instruction-level reference (#17).
 */
public final class LauncherFieldTypeTest {
    private static final Set<String> INTERNAL = Set.of("example/BootstrapTarget");
    private static final Set<String> BINARY = Set.of("example.BootstrapTarget");
    private static final String T = "Lexample/BootstrapTarget;";

    public static void main(String[] args) throws Exception {
        rejects(launcher(T, "()V"), "unused field of the application type");
        rejects(launcher("[" + T, "()V"), "field that is an array of the application type");
        rejects(launcher("I", "(" + T + ")V"), "method parameter of the application type");
        rejects(launcher("I", "()" + T), "method return of the application type");

        // A primitive-only launcher names no application type: the build may proceed.
        PackagedClassMapping.resources(jar(launcher("I", "()V")), INTERNAL, BINARY, Map.of());

        System.out.println("LauncherFieldTypeTest OK");
    }

    private static void rejects(byte[] launcher, String label) throws Exception {
        try {
            PackagedClassMapping.resources(jar(launcher), INTERNAL, BINARY, Map.of());
            throw new AssertionError("should reject " + label);
        } catch (java.io.IOException expected) {
            check(expected.getMessage().contains("Class map changes"), label + ": " + expected.getMessage());
        }
    }

    private static Map<String, byte[]> jar(byte[] launcher) {
        var files = new LinkedHashMap<String, byte[]>();
        files.put("app/Launcher.class", launcher);
        return files;
    }

    private static byte[] launcher(String fieldDescriptor, String methodDescriptor) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V1_8, ACC_PUBLIC | ACC_ABSTRACT, "app/Launcher", null, "java/lang/Object", null);
        cw.visitField(ACC_PRIVATE, "unused", fieldDescriptor, null, null).visitEnd();
        cw.visitMethod(ACC_PUBLIC | ACC_ABSTRACT, "m", methodDescriptor, null, null).visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}

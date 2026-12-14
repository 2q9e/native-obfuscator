package dev.nativeobfuscator;

import java.io.IOException;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Opcodes;

final class ForgeEntryPoints {
    private static final Set<String> ENTRY_ANNOTATIONS = Set.of(
        "Lcpw/mods/fml/common/Mod;",
        "Lnet/minecraftforge/fml/common/Mod;",
        "Lnet/neoforged/fml/common/Mod;",
        "Lnet/minecraftforge/fml/common/Mod$EventBusSubscriber;",
        "Lnet/neoforged/fml/common/Mod$EventBusSubscriber;",
        "Lnet/neoforged/fml/common/EventBusSubscriber;"
    );

    private ForgeEntryPoints() {}

    static void collect(Map<String, byte[]> jar, Map<String, String> classes) throws IOException {
        for (var entry : jar.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            var reader = ClassEntry.matching(entry.getKey(), ClassEntry.logicalPath(entry.getKey()), entry.getValue());
            if (reader == null) continue;
            try {
                collectClass(classes, reader);
            } catch (RuntimeException failure) {
                throw new IOException("Invalid class while checking Forge entrypoints: " + entry.getKey(), failure);
            }
        }
    }

    private static void collectClass(Map<String, String> classes, ClassReader reader) {
        String owner = reader.getClassName();
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                if (ENTRY_ANNOTATIONS.contains(descriptor)) classes.putIfAbsent(owner, "Forge annotated entrypoint");
                return null;
            }

            @Override
            public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                return new FieldVisitor(Opcodes.ASM9) {
                    @Override
                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        if (!descriptor.equals("Lcpw/mods/fml/common/SidedProxy;")
                            && !descriptor.equals("Lnet/minecraftforge/fml/common/SidedProxy;")) return null;
                        classes.putIfAbsent(owner, "Forge sided proxy field owner");
                        return new AnnotationVisitor(Opcodes.ASM9) {
                            @Override
                            public void visit(String key, Object value) {
                                if ((key.equals("clientSide") || key.equals("serverSide")) && value instanceof String name
                                    && !name.isBlank()) classes.putIfAbsent(name.replace('.', '/'), "Forge sided proxy");
                            }
                        };
                    }
                };
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    }
}

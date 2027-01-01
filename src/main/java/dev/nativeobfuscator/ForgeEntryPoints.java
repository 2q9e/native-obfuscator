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

    // A Forge role is a mandatory bytecode keep. It must survive even when the same owner was already
    // recorded as an optional Fabric/Quilt entrypoint (which the Minecraft default converts to native):
    // overwrite that optional reason so collection order cannot drop the mandatory keep, but keep the first
    // mandatory reason otherwise (#4).
    private static void putMandatory(Map<String, String> classes, String owner, String reason) {
        String existing = classes.get(owner);
        if (existing == null || existing.equals("Fabric entrypoint") || existing.equals("Quilt entrypoint"))
            classes.put(owner, reason);
    }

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
                if (ENTRY_ANNOTATIONS.contains(descriptor)) putMandatory(classes, owner, "Forge annotated entrypoint");
                return null;
            }

            @Override
            public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                return new FieldVisitor(Opcodes.ASM9) {
                    @Override
                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        if (!descriptor.equals("Lcpw/mods/fml/common/SidedProxy;")
                            && !descriptor.equals("Lnet/minecraftforge/fml/common/SidedProxy;")) return null;
                        putMandatory(classes, owner, "Forge sided proxy field owner");
                        return new AnnotationVisitor(Opcodes.ASM9) {
                            @Override
                            public void visit(String key, Object value) {
                                if ((key.equals("clientSide") || key.equals("serverSide")) && value instanceof String name
                                    && !name.isBlank()) putMandatory(classes, name.replace('.', '/'), "Forge sided proxy");
                            }
                        };
                    }
                };
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    }
}
